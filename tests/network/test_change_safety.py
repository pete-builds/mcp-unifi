"""What a change leaves on the controller when the call does not go to plan.

Each test drives the real client through respx against a small in-memory
controller, because the stub cannot show "the write landed and then the caller
went away" or two writes that overlap.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import anyio
import httpx
import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients.errors import UniFiError, outcome_unknown
from mcp_unifi.clients.integration import CreatedButUnreadError, IntegrationWrites
from mcp_unifi.clients.stubs import StubState
from mcp_unifi.clients.unifi import UniFiClient
from tests.network.conftest import BASE, _call

ROOT = BASE.removesuffix("/api/s/default")
LAN = {"_id": "lan", "name": "Default", "ip_subnet": "192.168.1.1/24"}
SERVICE = {
    "name": "plex",
    "mac": "aa:bb:cc:00:00:01",
    "ip": "192.168.1.10",
    "network_id": "lan",
    "ports": [32400],
    "wan_expose": True,
}
IOT = {"name": "iot", "vlan_id": 50, "passphrase": "hunter2hunter2"}


def _ok(data: Any) -> httpx.Response:
    return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": data})


def _legacy_site(on_post: Callable[[str], None] = lambda kind: None) -> dict[str, str]:
    """A legacy-firewall site. Returns what the call created and has not deleted."""
    live: dict[str, str] = {}
    respx.get(url__startswith=f"{ROOT}/integration/v1/sites").mock(
        return_value=httpx.Response(404, json={})
    )
    respx.get(f"{BASE}/rest/networkconf").mock(return_value=_ok([LAN]))
    respx.get(f"{ROOT}/v2/api/site/default/apgroups").mock(
        return_value=httpx.Response(200, json=[{"_id": "ap", "name": "All"}])
    )
    for path in ("networkconf", "wlanconf", "firewallrule"):

        async def create(request: httpx.Request, path: str = path) -> httpx.Response:
            live[path] = json.loads(request.content)["name"]
            on_post(path)
            await asyncio.sleep(0)  # where a pending cancellation is delivered
            return _ok([{"_id": path}])

        def delete(request: httpx.Request, path: str = path) -> httpx.Response:
            live.pop(path)
            return _ok([])

        respx.post(f"{BASE}/rest/{path}").mock(side_effect=create)
        respx.delete(f"{BASE}/rest/{path}/{path}").mock(side_effect=delete)
    return live


@respx.mock
@pytest.mark.parametrize("cancel_during", ["networkconf", "wlanconf", "firewallrule"])
@pytest.mark.parametrize("tool", ["create_iot_network", "create_guest_network"])
async def test_a_cancelled_composite_is_never_left_half_applied(
    real_server: FastMCP, tool: str, cancel_during: str
) -> None:
    """A client timeout during the SSID step left it broadcasting with no isolation rule."""
    args = {**IOT, "ssid": "guest"} if tool == "create_guest_network" else IOT
    with anyio.CancelScope() as caller:

        def cancel(kind: str) -> None:
            if kind == cancel_during:
                caller.cancel()

        live = _legacy_site(cancel)
        await _call(real_server, tool, args)
    assert set(live) == {"networkconf", "wlanconf", "firewallrule"}


@respx.mock
@pytest.mark.parametrize("cancel_during", ["user", "firewallrule"])
async def test_a_cancelled_service_is_never_left_half_applied(
    real_server: FastMCP, cancel_during: str
) -> None:
    landed: list[str] = []
    with anyio.CancelScope() as caller:

        def cancel(kind: str) -> None:
            if kind == cancel_during:
                caller.cancel()

        _legacy_site(cancel)
        respx.get(f"{BASE}/list/user").mock(return_value=_ok([]))
        for path in ("user", "firewallrule", "portforward"):

            async def write(request: httpx.Request, path: str = path) -> httpx.Response:
                landed.append(path)
                cancel(path)
                await asyncio.sleep(0)
                return _ok([{"_id": path}])

            respx.post(f"{BASE}/rest/{path}").mock(side_effect=write)
            respx.put(f"{BASE}/rest/{path}/{path}").mock(return_value=_ok([{"_id": path}]))
        await _call(real_server, "provision_homelab_service", SERVICE)
    assert landed == ["user", "firewallrule", "portforward"]


@respx.mock
async def test_a_composite_cancelled_then_refused_still_rolls_back(real_server: FastMCP) -> None:
    with anyio.CancelScope() as caller:
        live = _legacy_site(lambda kind: caller.cancel() if kind == "wlanconf" else None)
        respx.post(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(400, json={}))
        await _call(real_server, "create_iot_network", IOT)
    assert live == {}


@respx.mock
async def test_a_composite_cancelled_before_its_first_write_changes_nothing(
    real_server: FastMCP,
) -> None:
    live = _legacy_site()
    with anyio.CancelScope() as caller:

        def last_read(request: httpx.Request) -> httpx.Response:
            caller.cancel()
            return _ok([LAN])

        respx.get(f"{BASE}/rest/networkconf").mock(side_effect=last_read)
        await _call(real_server, "create_iot_network", IOT)
    assert live == {}


@respx.mock
async def test_a_rule_created_without_an_id_is_reported_as_left_behind(
    real_server: FastMCP,
) -> None:
    respx.get(url__startswith=f"{ROOT}/integration/v1/sites").mock(
        return_value=httpx.Response(404, json={})
    )
    respx.get(f"{BASE}/rest/networkconf").mock(return_value=_ok([LAN]))
    respx.get(f"{BASE}/list/user").mock(return_value=_ok([]))
    respx.post(f"{BASE}/rest/user").mock(return_value=_ok([{"_id": "lease"}]))
    respx.put(f"{BASE}/rest/user/lease").mock(return_value=_ok([{"_id": "lease"}]))
    respx.post(f"{BASE}/rest/firewallrule").mock(return_value=_ok([]))
    respx.post(f"{BASE}/rest/portforward").mock(return_value=httpx.Response(400, json={}))
    result = await _call(
        real_server,
        "provision_homelab_service",
        SERVICE,
    )
    assert result["rollback_complete"] is False
    left = [a for a in result["rolled_back"] if "firewall_rule" in a]
    assert left == [
        {"firewall_rule": None, "deleted": False, "reason": "the controller returned no id"}
    ]


@pytest.mark.parametrize("listed", [True, False], ids=["found-later", "never-listed"])
@pytest.mark.parametrize("kind", ["network", "wlan"])
@pytest.mark.parametrize("tool", ["create_iot_network", "create_guest_network"])
async def test_a_composite_undoes_or_names_a_record_it_could_not_read_back(
    stub_server: FastMCP, stub_state: StubState, tool: str, kind: str, listed: bool
) -> None:
    def records() -> list[dict[str, Any]]:
        return stub_state.networks if kind == "network" else stub_state.wlans

    before = len(records())
    create = getattr(stub_state, f"create_{kind}")

    def lands_unread(payload: dict[str, Any]) -> Any:
        create(payload)
        if listed:
            records()[-1]["external_id"] = "v1-new"
        raise CreatedButUnreadError(kind, "v1-new", "list failed")

    setattr(stub_state, f"create_{kind}", lands_unread)
    args = {**IOT, "ssid": "guest"} if tool == "create_guest_network" else IOT
    result = await _call(stub_server, tool, args)
    assert "v1 id v1-new" in result["error"]
    assert result["rollback_complete"] is listed
    assert len(records()) == before + (0 if listed else 1)
    if not listed:
        assert {kind: None, "external_id": "v1-new", "deleted": False} in result["rolled_back"]


@pytest.mark.parametrize("kind", ["network", "wlan"])
async def test_a_rollback_never_deletes_a_record_with_another_external_id(
    stub_server: FastMCP, stub_state: StubState, kind: str
) -> None:
    """Every Network 11 record has an external_id, so only an exact match is ours."""

    def records() -> list[dict[str, Any]]:
        return stub_state.networks if kind == "network" else stub_state.wlans

    records()[0]["external_id"] = "v1-theirs"
    before = [r["_id"] for r in records()]
    create = getattr(stub_state, f"create_{kind}")
    ours: list[str] = []

    def lands_unread(payload: dict[str, Any]) -> Any:
        create(payload)
        records()[-1]["external_id"] = "v1-ours"
        ours.append(records()[-1]["_id"])
        raise CreatedButUnreadError(kind, "v1-ours", "list failed")

    setattr(stub_state, f"create_{kind}", lands_unread)
    result = await _call(stub_server, "create_iot_network", IOT)

    assert [r["_id"] for r in records()] == before
    assert [a for a in result["rolled_back"] if kind in a] == [{kind: ours[0], "deleted": True}]


# --- Overlapping writes -------------------------------------------------------


def _device_store(device: dict[str, Any]) -> dict[str, Any]:
    """One device whose PUT replaces the listed fields, as the controller does."""

    async def read(request: httpx.Request) -> httpx.Response:
        body = _ok([json.loads(json.dumps(device))])
        await asyncio.sleep(0.01)
        return body

    def write(request: httpx.Request) -> httpx.Response:
        device.update(json.loads(request.content))
        return _ok([device])

    respx.get(f"{BASE}/stat/device").mock(side_effect=read)
    respx.put(f"{BASE}/rest/device/dev").mock(side_effect=write)
    return device


@respx.mock
async def test_two_ports_set_at_once_both_keep_their_change(real_server: FastMCP) -> None:
    device = _device_store(
        {"_id": "dev", "mac": "aa:bb:cc:00:00:01", "port_table": [{"port_idx": 1}, {"port_idx": 2}]}
    )
    await asyncio.gather(
        *(
            _call(
                real_server,
                "set_port_state",
                {"device_mac": device["mac"], "port_idx": idx, "enable": False},
            )
            for idx in (1, 2)
        )
    )
    assert sorted(o["port_idx"] for o in device["port_overrides"]) == [1, 2]


@respx.mock
async def test_two_radios_set_at_once_both_keep_their_change(real_server: FastMCP) -> None:
    device = _device_store(
        {
            "_id": "dev",
            "mac": "aa:bb:cc:00:00:01",
            "radio_table": [{"radio": "ng", "channel": 1}, {"radio": "na", "channel": 36}],
        }
    )
    await asyncio.gather(
        *(
            _call(
                real_server,
                "set_radio_channel",
                {"device_mac": device["mac"], "band": band, "channel": channel},
            )
            for band, channel in (("2g", "6"), ("5g", "44"))
        )
    )
    assert [r["channel"] for r in device["radio_table"]] == [6, 44]


def _honeypot_store(ips: list[str]) -> dict[str, Any]:
    """The honeypot setting, whose write replaces the whole list."""
    stored: dict[str, Any] = {
        "key": "ips",
        "honeypot": [{"network_id": "lan", "ip_address": ip, "version": "v4"} for ip in ips],
    }

    async def read(request: httpx.Request) -> httpx.Response:
        body = _ok([dict(stored)])
        await asyncio.sleep(0.01)
        return body

    def write(request: httpx.Request) -> httpx.Response:
        stored.update(json.loads(request.content))
        return _ok([stored])

    respx.get(f"{BASE}/rest/networkconf").mock(return_value=_ok([LAN]))
    respx.get(f"{BASE}/rest/setting/ips").mock(side_effect=read)
    respx.post(f"{BASE}/set/setting/ips").mock(side_effect=write)
    return stored


@respx.mock
async def test_two_honeypots_created_at_once_are_both_kept(real_server: FastMCP) -> None:
    stored = _honeypot_store([])
    await asyncio.gather(
        *(
            _call(real_server, "create_honeypot", {"network_id": "lan", "ip": ip})
            for ip in ("192.168.1.10", "192.168.1.11")
        )
    )
    assert [h["ip_address"] for h in stored["honeypot"]] == ["192.168.1.10", "192.168.1.11"]


@respx.mock
async def test_two_honeypots_deleted_at_once_are_both_gone(real_server: FastMCP) -> None:
    stored = _honeypot_store(["192.168.1.10", "192.168.1.11", "192.168.1.12"])
    previews = [
        await _call(real_server, "delete_honeypot", {"id": f"lan:{ip}"})
        for ip in ("192.168.1.10", "192.168.1.11")
    ]
    await asyncio.gather(
        *(
            _call(real_server, "confirm_destructive_action", {"token": preview["token"]})
            for preview in previews
        )
    )
    assert [h["ip_address"] for h in stored["honeypot"]] == ["192.168.1.12"]


# --- A 2xx that does not say what happened ------------------------------------


@respx.mock
async def test_a_write_answered_with_a_page_has_an_unknown_outcome() -> None:
    client = UniFiClient(host="gateway.test", api_key="k")
    page = httpx.Response(200, text="<html>login</html>")
    respx.route(host="gateway.test").mock(return_value=page)
    try:
        with pytest.raises(UniFiError) as legacy:
            await client.create_port_forward({"name": "x"})
        with pytest.raises(UniFiError) as v2:
            await client.create_traffic_rule({"name": "x"})
        with pytest.raises(UniFiError) as v1:
            await IntegrationWrites(client)._request("POST", "/sites/s/networks", json={})
        with pytest.raises(UniFiError) as read:
            await client.list_devices()
    finally:
        await client.aclose()
    assert all(outcome_unknown(e.value) for e in (legacy, v2, v1))
    assert not outcome_unknown(read.value)
