"""Behaviour that could break without any other test failing.

A review on 2026-12-29 broke the source by hand in 70 places and ran every
test that executes the broken line. Each test here fails for one of the
breakages that got through, or covers the boundary beside it. The docstrings
name the breakage.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients import integration_translate as tr
from mcp_unifi.clients.integration import IntegrationWrites
from mcp_unifi.clients.protect import ProtectClient
from mcp_unifi.clients.protect_stubs import ProtectStubState, make_protect_stub_state
from mcp_unifi.clients.stubs import StubState
from mcp_unifi.clients.unifi import UniFiClient, UniFiError
from mcp_unifi.clients.unifi_os import (
    LOGIN_PATH,
    UniFiOSAuthError,
    UniFiOSClient,
    UniFiOSError,
)
from mcp_unifi.config import Settings
from mcp_unifi.modules.network import _backup_zbf
from mcp_unifi.server import build_server
from tests.network.conftest import BASE, _call

ROOT = "https://gateway.test:443/proxy/network"


@pytest.fixture
def server(stub_settings: Settings, stub_state: StubState) -> FastMCP:
    return build_server(stub_settings, stub=stub_state)


# ---------------------------------------------------------------------------
# Composite rollback
# ---------------------------------------------------------------------------


async def test_a_rollback_that_leaves_a_field_behind_is_not_complete(
    server: FastMCP, stub_state: StubState
) -> None:
    """Breakage: ``_rollback_complete`` ignores ``not_restored``.

    The Echo Dot has a client record and no reservation. The call writes a
    fixed IP to it, then the port forward fails. The IP cannot be removed from
    the record again, so the envelope must not say the rollback was complete.
    """
    stub_state.fail_next("create_port_forward", UniFiError("injected"))

    result = await _call(
        server,
        "provision_homelab_service",
        {
            "name": "svc",
            "mac": "aa:bb:cc:00:00:04",
            "ip": "192.168.1.61",
            "network_id": stub_state.networks[0]["_id"],
            "ports": [80],
            "wan_expose": True,
        },
    )

    lease = next(a for a in result["rolled_back"] if "dhcp_lease" in a)
    assert "fixed_ip" in lease["not_restored"]
    assert result["rollback_complete"] is False


# ---------------------------------------------------------------------------
# Backup and restore
# ---------------------------------------------------------------------------


async def _restore(server: FastMCP, envelope: dict[str, Any]) -> dict[str, Any]:
    preview = await _call(
        server, "restore_config", {"backup_json": json.dumps(envelope), "dry_run": False}
    )
    assert preview["preview"] is True, preview
    result: dict[str, Any] = await _call(
        server, "confirm_destructive_action", {"token": preview["token"]}
    )
    return result


async def test_restore_rollback_removes_the_newest_object_first(
    server: FastMCP, stub_state: StubState
) -> None:
    """Breakage: the rollback runs in creation order.

    That deletes a network while the WLAN on it still exists, which a console
    can refuse.
    """
    network = stub_state.create_network(
        {"name": "Lab", "purpose": "corporate", "vlan": 70, "ip_subnet": "10.70.0.1/24"}
    )
    wlan = stub_state.create_wlan({"name": "Lab", "networkconf_id": network["_id"]})
    envelope = await _call(server, "backup_config", {})
    stub_state.delete_wlan(wlan["_id"])
    stub_state.delete_network(network["_id"])
    stub_state.delete_firewall_rule(stub_state.firewall_rules[0]["_id"])
    stub_state.fail_next("create_firewall_rule", UniFiError("injected"))

    result = await _restore(server, envelope)

    assert [a["type"] for a in result["rolled_back"]] == ["wlans", "networks"]
    assert result["rollback_complete"] is True


async def test_a_network_secret_alone_marks_the_backup_as_stripped(
    server: FastMCP, stub_state: StubState
) -> None:
    """Breakage: only WLAN secrets set ``secrets_stripped``.

    A site with a VPN and no WLAN would then restore the VPN with the
    placeholder as its key and no warning.
    """
    stub_state.wlans.clear()
    assert (await _call(server, "backup_config", {}))["secrets_stripped"] is False

    stub_state.create_network({"name": "VPN", "purpose": "vpn", "x_ipsec_pre_shared_key": "s3cr3t"})
    envelope = await _call(server, "backup_config", {})

    assert envelope["secrets_stripped"] is True
    assert "s3cr3t" not in json.dumps(envelope)


@pytest.mark.parametrize(
    ("flag", "kept"),
    [({"predefined": False}, 1), ({"predefined": True}, 0), ({"predefined": None}, 0), ({}, 0)],
    ids=["user", "predefined", "null", "missing"],
)
def test_only_a_policy_marked_as_the_operators_is_backed_up(
    flag: dict[str, Any], kept: int
) -> None:
    """Breakage: a policy with no ``predefined`` flag is treated as the operator's."""
    zones = [{"_id": "z1", "name": "Internal"}, {"_id": "z2", "name": "External"}]
    policy = {
        "_id": "p1",
        "name": "p",
        "action": "BLOCK",
        "source": {"zone_id": "z1"},
        "destination": {"zone_id": "z2"},
        **flag,
    }
    sections = _backup_zbf.backup_sections(policies=[policy], zones=zones, networks=[], groups=[])
    assert len(sections["firewall_policies"]) == kept


# ---------------------------------------------------------------------------
# The exposure audit
# ---------------------------------------------------------------------------


async def test_a_port_forward_without_an_enabled_key_is_reported(
    server: FastMCP, stub_state: StubState
) -> None:
    """Breakage: a forward with no ``enabled`` key is left out as if it were off."""
    del stub_state.port_forwards[0]["enabled"]

    result = await _call(server, "audit_open_ports", {})

    assert [p["name"] for p in result["port_forwards"]] == ["HTTPS to NAS"]


async def test_a_renamed_external_zone_is_still_the_wan(
    server: FastMCP, stub_state: StubState
) -> None:
    """Breakage: the ``external`` zone key is dropped, and only the zone's name is left."""
    wan = next(z for z in stub_state.firewall_zones if z["zone_key"] == "wan")
    wan.update({"zone_key": "external", "name": "Uplinks"})
    policy = stub_state.firewall_policies[0]
    policy.update({"name": "Open door", "predefined": False, "connection_state_type": "ALL"})

    result = await _call(server, "audit_open_ports", {})

    assert result["wan_zone_resolved"] is True
    assert [p["name"] for p in result["wan_accept_policies"]] == ["Open door"]


# ---------------------------------------------------------------------------
# Integration API writes
# ---------------------------------------------------------------------------

V1_NETWORK: dict[str, Any] = {
    "management": "GATEWAY",
    "id": "v1-net",
    "name": "IoT",
    "enabled": True,
    "vlanId": 50,
    "ipv4Configuration": {"hostIpAddress": "10.20.30.1", "prefixLength": 24},
}


@pytest.mark.parametrize(
    ("vlan", "sent"), [(1, False), (2, True), (4094, True), (4095, False), (True, False)]
)
def test_an_updated_vlan_id_stays_inside_the_v1_range(vlan: object, sent: bool) -> None:
    """Breakage: the bounds of ``network_put_body`` move by one."""
    body = tr.network_put_body(V1_NETWORK, {"vlan": vlan})
    assert (body is not None and body["vlanId"] == vlan) is sent


@respx.mock
async def test_a_404_on_one_record_does_not_turn_the_integration_api_off() -> None:
    """Breakage: any 404 marks the whole collection as absent.

    A 404 on a create means the route is missing. A 404 on an update means
    that one record is gone, and the next create must still use v1.
    """
    site = "88f7af54-98f8-306a-a1c7-c9349722b1f6"
    v1 = f"{ROOT}/integration/v1/sites/{site}/networks"
    private = f"{BASE}/rest/networkconf"
    respx.get(f"{ROOT}/integration/v1/sites").mock(
        return_value=httpx.Response(
            200, json={"data": [{"id": site, "internalReference": "default"}]}
        )
    )
    old = {
        "_id": "p-old",
        "external_id": "v1-net",
        "name": "IoT",
        "purpose": "corporate",
        "vlan_enabled": True,
        "vlan": 50,
    }
    new = {"_id": "p-new", "external_id": "v1-new", "name": "Lab"}
    respx.get(private).mock(return_value=httpx.Response(200, json={"data": [old, new]}))
    respx.get(f"{v1}/v1-net").mock(return_value=httpx.Response(200, json=V1_NETWORK))
    update = respx.put(f"{v1}/v1-net").mock(
        return_value=httpx.Response(404, json={"code": "not-found"})
    )
    respx.put(f"{private}/p-old").mock(return_value=httpx.Response(200, json={"data": [old]}))
    create = respx.post(v1).mock(return_value=httpx.Response(201, json={"id": "v1-new"}))

    client = UniFiClient(host="gateway.test", api_key="test-api-key-1234")
    writes = IntegrationWrites(client)
    await writes.update_network("p-old", {"name": "Things"})
    record = await writes.create_network(
        {
            "name": "Lab",
            "purpose": "corporate",
            "vlan_enabled": True,
            "vlan": 77,
            "ip_subnet": "10.0.77.1/24",
            "dhcpd_enabled": True,
            "dhcpd_start": "10.0.77.6",
            "dhcpd_stop": "10.0.77.254",
            "enabled": True,
        }
    )
    await client.aclose()

    assert update.called and create.called
    assert record == new


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("gateway_type", ["ugw", "udm"])
@respx.mock
async def test_gateway_stats_find_both_gateway_types(
    real_settings: Settings, gateway_type: str
) -> None:
    """Breakage: ``udm`` is dropped, so every Dream Machine answers ``{}``."""
    respx.get(f"{BASE}/stat/device").mock(
        return_value=httpx.Response(
            200, json={"data": [{"type": "uap", "mac": "ap"}, {"type": gateway_type, "mac": "gw"}]}
        )
    )
    client = UniFiClient(host="gateway.test", api_key="test-api-key-1234")
    result = await _call(build_server(real_settings, unifi=client), "get_gateway_stats")
    await client.aclose()
    assert result["mac"] == "gw"


# ---------------------------------------------------------------------------
# Protect writes
# ---------------------------------------------------------------------------


@pytest.fixture
def protect_state() -> ProtectStubState:
    return make_protect_stub_state()


@pytest.fixture
def protect_server(
    stub_settings: Settings, protect_state: ProtectStubState, monkeypatch: pytest.MonkeyPatch
) -> FastMCP:
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "protect")
    return build_server(stub_settings, protect_stub=protect_state)


async def test_privacy_mode_turns_off_as_well_as_on(
    protect_server: FastMCP, protect_state: ProtectStubState
) -> None:
    """Breakage: the patch always enables the mask, so a camera stays blind."""
    camera_id = protect_state.cameras[0]["id"]
    for enabled in (True, False):
        result = await _call(
            protect_server, "set_camera_privacy_mode", {"camera_id": camera_id, "enabled": enabled}
        )
        assert result["privacyMask"]["enabled"] is enabled


@respx.mock
async def test_a_camera_patch_reaches_the_console() -> None:
    """Breakage: the real Protect client sends an empty body."""
    route = respx.patch("https://gateway.test:443/proxy/protect/api/cameras/c1").mock(
        return_value=httpx.Response(200, json={"id": "c1"})
    )
    client = ProtectClient(host="gateway.test", api_key="test-api-key-real", port=443)
    await client.update_camera("c1", {"privacyMask": {"enabled": False}})
    await client.aclose()
    assert json.loads(route.calls.last.request.content) == {"privacyMask": {"enabled": False}}


# ---------------------------------------------------------------------------
# Undo steps that fail, and damaged backups. No test ran these lines before.
# ---------------------------------------------------------------------------


async def test_a_restore_that_cannot_undo_itself_says_so(
    server: FastMCP, stub_state: StubState
) -> None:
    """The delete that undoes a create fails. The object is still there."""
    envelope = await _call(server, "backup_config", {})
    stub_state.delete_wlan(stub_state.wlans[0]["_id"])
    stub_state.delete_firewall_rule(stub_state.firewall_rules[0]["_id"])
    stub_state.fail_next("create_firewall_rule", UniFiError("injected"))
    stub_state.fail_next("delete_wlan", UniFiError("the console is busy"))

    result = await _restore(server, envelope)

    assert result["rolled_back"] == [
        {"type": "wlans", "id": stub_state.wlans[0]["_id"], "deleted": False}
    ]
    assert result["rollback_complete"] is False


@pytest.mark.parametrize(
    ("resources", "message"),
    [
        ({"networks": {}}, "resources.networks must be a list"),
        ({"networks": ["Default"]}, "resources.networks contains a non-object entry"),
        ({"firewall_policies": [1]}, "resources.firewall_policies must be a list of objects"),
        ([], "missing the 'resources' object"),
    ],
)
async def test_a_damaged_backup_is_refused_before_any_write(
    server: FastMCP, stub_state: StubState, resources: Any, message: str
) -> None:
    envelope = await _call(server, "backup_config", {})
    before = json.dumps(vars(stub_state), default=str, sort_keys=True)

    result = await _call(
        server,
        "restore_config",
        {"backup_json": json.dumps({**envelope, "resources": resources}), "dry_run": False},
    )

    assert message in result["error"]
    assert "token" not in result
    assert json.dumps(vars(stub_state), default=str, sort_keys=True) == before


# ---------------------------------------------------------------------------
# UniFi OS console login. It sends an admin password, and no test ran it.
# ---------------------------------------------------------------------------

CONSOLE = "https://gateway.test:443"
CONSOLE_PASSWORD = "console-admin-password"


def _console_client(password: str = CONSOLE_PASSWORD) -> UniFiOSClient:
    return UniFiOSClient(host="gateway.test", username="local-admin", password=password)


@respx.mock
async def test_an_expired_console_session_logs_in_again_once() -> None:
    login = respx.post(f"{CONSOLE}{LOGIN_PATH}").mock(
        side_effect=[
            httpx.Response(
                200, headers={"set-cookie": "TOKEN=one; path=/", "x-updated-csrf-token": "c1"}
            ),
            httpx.Response(
                200, headers={"set-cookie": "TOKEN=two; path=/", "x-updated-csrf-token": "c2"}
            ),
        ]
    )
    read = respx.get(f"{CONSOLE}/api/firmware/update").mock(
        side_effect=[
            httpx.Response(200, json={"n": 1}),
            httpx.Response(401),
            httpx.Response(200, json={"n": 2}),
        ]
    )
    client = _console_client()

    assert await client.get_session_json("/api/firmware/update") == {"n": 1}
    assert login.call_count == 1
    assert await client.get_session_json("/api/firmware/update") == {"n": 2}
    await client.aclose()

    assert login.call_count == 2
    assert json.loads(login.calls[0].request.content) == {
        "username": "local-admin",
        "password": CONSOLE_PASSWORD,
    }
    last = read.calls.last.request
    assert last.headers["x-csrf-token"] == "c2"
    assert "TOKEN=two" in last.headers["cookie"]


@pytest.mark.parametrize(
    ("login", "read", "error", "logins"),
    [
        (httpx.Response(401, text="no"), None, UniFiOSAuthError, 1),
        (httpx.Response(500, text="no"), None, UniFiOSError, 1),
        (httpx.ConnectTimeout("slow"), None, UniFiOSError, 1),
        (httpx.Response(200), httpx.Response(401), UniFiOSAuthError, 2),
        (httpx.Response(200), httpx.Response(500), UniFiOSError, 1),
    ],
    ids=["refused", "login-500", "login-timeout", "read-401-twice", "read-500"],
)
@respx.mock
async def test_a_failed_console_login_is_an_error_without_the_password(
    login: Any, read: Any, error: type[Exception], logins: int
) -> None:
    """One attempt per 401, never a loop: a console locks an account out."""
    login_route = respx.post(f"{CONSOLE}{LOGIN_PATH}").mock(
        **({"side_effect": login} if isinstance(login, Exception) else {"return_value": login})
    )
    read_route = respx.get(f"{CONSOLE}/api/firmware/update").mock(return_value=read)
    client = _console_client()

    with pytest.raises(error) as caught:
        await client.get_session_json("/api/firmware/update")
    await client.aclose()

    assert CONSOLE_PASSWORD not in str(caught.value)
    assert login_route.call_count == logins
    assert read_route.called is (read is not None)


@respx.mock
async def test_no_console_password_means_no_login_request() -> None:
    client = _console_client(password="")
    with pytest.raises(UniFiOSAuthError, match="not configured"):
        await client.get_session_json("/api/firmware/update")
    await client.aclose()
    assert not respx.calls
