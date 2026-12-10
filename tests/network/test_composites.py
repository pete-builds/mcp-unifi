"""Tests for ``mcp_unifi.modules.network.composites``.

Split from the pre-Step-5 ``tests/test_tools.py``. Bodies are unchanged.
Covers create_iot_network, create_guest_network, provision_homelab_service,
quarantine_client across stub and real (respx-mocked) modes, including every
rollback path.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
import respx
from fastmcp import FastMCP
from fastmcp.exceptions import ValidationError

from mcp_unifi.clients.stubs import StubState
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.clients.zone_policy import PolicyBodyError
from mcp_unifi.config import Settings
from mcp_unifi.modules.network import composites
from mcp_unifi.server import build_server
from tests.network.conftest import BASE, _call

# v2 AP-groups endpoint sits at /v2/api/site/<site>/apgroups (not under BASE,
# which targets the legacy /api/s/<site>/... prefix). create_wlan resolves the
# default group via this endpoint before POSTing /rest/wlanconf, so every
# real-mode composite that exercises WLAN creation must mock it.
APGROUPS_URL = "https://gateway.test:443/proxy/network/v2/api/site/default/apgroups"
_DEFAULT_APGROUPS_BODY = [{"_id": "apg-default", "attr_hidden_id": "default", "name": "Default"}]


def _mock_default_apgroups() -> None:
    """Register a respx mock returning a single default AP group."""
    respx.get(APGROUPS_URL).mock(return_value=httpx.Response(200, json=_DEFAULT_APGROUPS_BODY))


def _mock_lan_networks() -> None:
    """Register the site's existing LAN, which the isolation composites check
    ``main_lan_subnet`` against before writing anything."""
    respx.get(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(
            200, json={"data": [{"_id": "lan", "name": "Default", "ip_subnet": "192.168.1.1/24"}]}
        )
    )


def _mock_lease_network() -> None:
    """Register network ``n1``, which provision_homelab_service resolves the
    caller's ``network_id`` against before anything is written."""
    respx.get(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(
            200,
            json={"data": [{"_id": "n1", "legacy_id": "6a0525dd18ec98252c8a0001", "name": "LAN"}]},
        )
    )


# ---------------------------------------------------------------------------
# create_iot_network — stub
# ---------------------------------------------------------------------------


async def test_create_iot_network_happy_path(stub_server: FastMCP, stub_state: StubState) -> None:
    result = await _call(
        stub_server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 20, "passphrase": "iot-pass-1234"},
    )
    assert result["network"]["name"] == "IoT"
    assert result["wlan"]["name"] == "IoT"
    assert result["wlan"]["x_passphrase"] == "[REDACTED]"
    assert result["firewall_rule"]["name"] == "Block IoT -> Main LAN"
    assert result["firewall_rule"]["src_address"] == "10.0.20.0/24"
    assert "iot-pass-1234" not in json.dumps(result)
    # State should reflect all three resources. Networks: seed LAN + seed WAN
    # + the created IoT network.
    assert len(stub_state.list_networks()) == 3
    assert len(stub_state.list_wlans()) == 2
    assert len(stub_state.list_firewall_rules()) == 2


async def test_create_iot_network_no_isolation(stub_server: FastMCP, stub_state: StubState) -> None:
    result = await _call(
        stub_server,
        "create_iot_network",
        {
            "name": "Trusted",
            "vlan_id": 25,
            "passphrase": "trust-pass-99",
            "isolate": False,
        },
    )
    assert result["firewall_rule"] is None
    assert len(stub_state.list_firewall_rules()) == 1  # only the seed rule


async def test_create_iot_network_validates_vlan_range(stub_server: FastMCP) -> None:
    # Refused by the input schema before the tool body runs.
    with pytest.raises(ValidationError, match="vlan_id"):
        await _call(
            stub_server,
            "create_iot_network",
            {"name": "Bad", "vlan_id": 0, "passphrase": "x"},
        )


async def test_create_iot_network_rollback_on_wlan_failure(
    stub_settings: Settings, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If WLAN creation fails after VLAN, the VLAN must be rolled back."""
    from mcp_unifi.clients.unifi import UniFiError

    def boom(_payload: dict[str, Any]) -> dict[str, Any]:
        raise UniFiError("simulated WLAN failure")

    monkeypatch.setattr(stub_state, "create_wlan", boom)

    server = build_server(stub_settings, stub=stub_state)
    result = await _call(
        server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 30, "passphrase": "iot-pass-x"},
    )
    assert "WLAN" in result["error"] or "wlan" in result["error"]
    assert result["partial"]["network"] is not None
    assert result["partial"]["wlan"] is None
    # VLAN should be cleaned up in rollback, leaving the seed (LAN + WAN).
    assert len(stub_state.list_networks()) == 2
    assert any(
        action.get("network") == result["partial"]["network"]["_id"]
        for action in result["rolled_back"]
    )


async def test_create_iot_network_rollback_on_firewall_failure(
    stub_settings: Settings, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If firewall creation fails, both the WLAN AND VLAN must be rolled back."""
    from mcp_unifi.clients.unifi import UniFiError

    def boom(_payload: dict[str, Any]) -> dict[str, Any]:
        raise UniFiError("simulated firewall failure")

    monkeypatch.setattr(stub_state, "create_firewall_rule", boom)

    server = build_server(stub_settings, stub=stub_state)
    result = await _call(
        server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 40, "passphrase": "iot-pass-y"},
    )
    assert "firewall" in result["error"].lower()
    assert result["partial"]["network"] is not None
    assert result["partial"]["wlan"] is not None
    # Both VLAN and WLAN should be cleaned up, leaving the seed (LAN + WAN).
    assert len(stub_state.list_networks()) == 2
    assert len(stub_state.list_wlans()) == 1
    rolled_kinds = {next(iter(action.keys() - {"deleted"})) for action in result["rolled_back"]}
    assert "wlan" in rolled_kinds
    assert "network" in rolled_kinds


async def test_create_iot_network_rollback_on_vlan_failure(
    stub_settings: Settings, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If VLAN creation itself fails, nothing was created and rollback is empty."""
    from mcp_unifi.clients.unifi import UniFiError

    def boom(_payload: dict[str, Any]) -> dict[str, Any]:
        raise UniFiError("simulated VLAN failure")

    monkeypatch.setattr(stub_state, "create_network", boom)

    server = build_server(stub_settings, stub=stub_state)
    result = await _call(
        server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 50, "passphrase": "iot-pass-z"},
    )
    assert "vlan" in result["error"].lower() or "VLAN" in result["error"]
    assert result["partial"]["network"] is None
    assert result["rolled_back"] == []


async def test_create_iot_network_subnet_override(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    # The trusted subnet must belong to a network on the site (finding C4).
    stub_state.networks[0]["ip_subnet"] = "172.16.0.1/24"
    result = await _call(
        stub_server,
        "create_iot_network",
        {
            "name": "Custom",
            "vlan_id": 80,
            "passphrase": "custom-pass",
            "subnet": "172.16.80.0/24",
            "main_lan_subnet": "172.16.0.0/24",
        },
    )
    # v0.6.0: ip_subnet normalizes to gateway form so the controller stops
    # silently rewriting (or refusing) the network-form input.
    assert result["network"]["ip_subnet"] == "172.16.80.1/24"
    # Firewall src/dst stay in network form so the rules read naturally.
    assert result["firewall_rule"]["src_address"] == "172.16.80.0/24"
    assert result["firewall_rule"]["dst_address"] == "172.16.0.0/24"


# ---------------------------------------------------------------------------
# create_iot_network — real
# ---------------------------------------------------------------------------


@respx.mock
async def test_real_iot_network_full_flow(real_server: FastMCP) -> None:
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "net-id"}]})
    )
    respx.post(f"{BASE}/rest/wlanconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "wlan-id"}]})
    )
    respx.post(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "fw-id"}]})
    )
    result = await _call(
        real_server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 30, "passphrase": "real-pass"},
    )
    assert result["network"]["_id"] == "net-id"
    assert result["wlan"]["_id"] == "wlan-id"
    assert result["firewall_rule"]["_id"] == "fw-id"


@respx.mock
async def test_real_iot_network_rolls_back_on_wlan_failure(
    real_server: FastMCP,
) -> None:
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "rb-net"}]})
    )
    respx.post(f"{BASE}/rest/wlanconf").mock(return_value=httpx.Response(500, text="boom"))
    delete_route = respx.delete(f"{BASE}/rest/networkconf/rb-net").mock(
        return_value=httpx.Response(200)
    )
    result = await _call(
        real_server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 40, "passphrase": "real-pass-2"},
    )
    assert "wlan" in result["error"].lower()
    assert delete_route.called  # rollback ran
    assert any(a.get("network") == "rb-net" for a in result["rolled_back"])


@respx.mock
async def test_real_iot_network_rolls_back_firewall_and_wlan(
    real_server: FastMCP,
) -> None:
    """Firewall rule fails after WLAN: both WLAN and VLAN must be cleaned up."""
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "rb-net"}]})
    )
    respx.post(f"{BASE}/rest/wlanconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "rb-wlan"}]})
    )
    respx.post(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(500, text="fw boom"))
    wlan_delete = respx.delete(f"{BASE}/rest/wlanconf/rb-wlan").mock(
        return_value=httpx.Response(200)
    )
    net_delete = respx.delete(f"{BASE}/rest/networkconf/rb-net").mock(
        return_value=httpx.Response(200)
    )
    result = await _call(
        real_server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 60, "passphrase": "rb-pass"},
    )
    assert "firewall" in result["error"].lower()
    assert wlan_delete.called
    assert net_delete.called
    rolled_kinds = {next(iter(a.keys() - {"deleted"})) for a in result["rolled_back"]}
    assert rolled_kinds == {"wlan", "network"}


@respx.mock
async def test_real_iot_network_rollback_records_delete_failure(
    real_server: FastMCP,
) -> None:
    """Rollback should be best-effort: delete failures are logged, not raised."""
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "stuck-net"}]})
    )
    respx.post(f"{BASE}/rest/wlanconf").mock(return_value=httpx.Response(500, text="wlan boom"))
    # Rollback delete also fails — the response should still come back cleanly.
    respx.delete(f"{BASE}/rest/networkconf/stuck-net").mock(
        return_value=httpx.Response(409, text="cannot delete")
    )
    result = await _call(
        real_server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 70, "passphrase": "stuck-pass"},
    )
    assert "wlan" in result["error"].lower()
    # The delete attempt should be recorded with deleted=False
    network_actions = [a for a in result["rolled_back"] if "network" in a]
    assert network_actions and network_actions[0]["deleted"] is False


# ---------------------------------------------------------------------------
# provision_homelab_service — stub
# ---------------------------------------------------------------------------


async def test_provision_homelab_service_lan_only(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    net_id = stub_state.list_networks()[0]["_id"]
    result = await _call(
        stub_server,
        "provision_homelab_service",
        {
            "name": "Pi-hole",
            "mac": "aa:bb:cc:dd:ee:ff",
            "ip": "192.168.1.53",
            "network_id": net_id,
            "ports": [53, 80],
        },
    )
    assert result["lease"]["fixed_ip"] == "192.168.1.53"
    assert result["firewall_rule"] is not None
    assert result["firewall_rule"]["dst_address"] == "192.168.1.53/32"
    assert result["port_forwards"] == []


async def test_provision_homelab_service_with_wan_expose(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    net_id = stub_state.list_networks()[0]["_id"]
    result = await _call(
        stub_server,
        "provision_homelab_service",
        {
            "name": "Web",
            "mac": "aa:bb:cc:dd:ee:01",
            "ip": "192.168.1.99",
            "network_id": net_id,
            "ports": [80, 443],
            "wan_expose": True,
        },
    )
    assert len(result["port_forwards"]) == 2
    ports = {pf["fwd_port"] for pf in result["port_forwards"]}
    assert ports == {"80", "443"}


async def test_provision_homelab_service_no_ports(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    net_id = stub_state.list_networks()[0]["_id"]
    result = await _call(
        stub_server,
        "provision_homelab_service",
        {
            "name": "Storage",
            "mac": "aa:bb:cc:dd:ee:02",
            "ip": "192.168.1.20",
            "network_id": net_id,
        },
    )
    assert result["lease"] is not None
    assert result["firewall_rule"] is None
    assert result["port_forwards"] == []


async def test_provision_homelab_service_rollback_on_firewall_failure(
    stub_settings: Settings, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If firewall creation fails after the lease, the lease is rolled back."""
    from mcp_unifi.clients.unifi import UniFiError

    def boom(_payload: dict[str, Any]) -> dict[str, Any]:
        raise UniFiError("simulated firewall failure")

    monkeypatch.setattr(stub_state, "create_firewall_rule", boom)

    server = build_server(stub_settings, stub=stub_state)
    net_id = stub_state.list_networks()[0]["_id"]
    result = await _call(
        server,
        "provision_homelab_service",
        {
            "name": "Pi",
            "mac": "aa:bb:cc:dd:ee:03",
            "ip": "192.168.1.77",
            "network_id": net_id,
            "ports": [80],
        },
    )
    assert "firewall" in result["error"].lower()
    # The lease should have been rolled back.
    assert all(lease["fixed_ip"] != "192.168.1.77" for lease in stub_state.list_dhcp_leases())
    rolled_kinds = {next(iter(a.keys() - {"deleted"})) for a in result["rolled_back"]}
    assert "dhcp_lease" in rolled_kinds


async def test_provision_homelab_service_rollback_on_port_forward_failure(
    stub_settings: Settings, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If a port-forward fails, the firewall rule and lease must both roll back."""
    from mcp_unifi.clients.unifi import UniFiError

    def boom(_payload: dict[str, Any]) -> dict[str, Any]:
        raise UniFiError("simulated port-forward failure")

    monkeypatch.setattr(stub_state, "create_port_forward", boom)

    server = build_server(stub_settings, stub=stub_state)
    net_id = stub_state.list_networks()[0]["_id"]
    result = await _call(
        server,
        "provision_homelab_service",
        {
            "name": "App",
            "mac": "aa:bb:cc:dd:ee:04",
            "ip": "192.168.1.88",
            "network_id": net_id,
            "ports": [80, 443],
            "wan_expose": True,
        },
    )
    assert "port_forward" in result["error"].lower() or "port-forward" in result["error"].lower()
    rolled_kinds = {next(iter(a.keys() - {"deleted"})) for a in result["rolled_back"]}
    assert "dhcp_lease" in rolled_kinds
    assert "firewall_rule" in rolled_kinds


async def test_provision_homelab_service_rollback_on_lease_failure(
    stub_settings: Settings, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lease failure means nothing was created and rollback is empty."""
    from mcp_unifi.clients.unifi import UniFiError

    def boom(_payload: dict[str, Any]) -> dict[str, Any]:
        raise UniFiError("simulated lease failure")

    monkeypatch.setattr(stub_state, "create_dhcp_lease", boom)

    server = build_server(stub_settings, stub=stub_state)
    net_id = stub_state.list_networks()[0]["_id"]
    result = await _call(
        server,
        "provision_homelab_service",
        {
            "name": "X",
            "mac": "aa:bb:cc:dd:ee:05",
            "ip": "192.168.1.55",
            "network_id": net_id,
            "ports": [22],
        },
    )
    assert "lease" in result["error"].lower()
    assert result["partial"]["lease"] is None
    assert result["rolled_back"] == []


# ---------------------------------------------------------------------------
# quarantine_client — stub
# ---------------------------------------------------------------------------


async def test_quarantine_client_stub(stub_server: FastMCP) -> None:
    result = await _call(
        stub_server,
        "quarantine_client",
        {"mac": "aa:bb:cc:00:00:04", "reason": "suspicious DNS traffic"},
    )
    assert result["quarantined"] is True
    assert result["mac"] == "aa:bb:cc:00:00:04"


async def test_quarantine_client_missing(stub_server: FastMCP) -> None:
    result = await _call(
        stub_server,
        "quarantine_client",
        {"mac": "ff:ff:ff:ff:ff:ff", "reason": ""},
    )
    assert "not found" in result["error"]


# ---------------------------------------------------------------------------
# create_guest_network — stub
# ---------------------------------------------------------------------------


async def test_create_guest_network_happy_path(stub_server: FastMCP, stub_state: StubState) -> None:
    result = await _call(
        stub_server,
        "create_guest_network",
        {
            "name": "Guest",
            "ssid": "Guest WiFi",
            "passphrase": "guestpass1",
            "vlan_id": 90,
            "schedule": "weekdays-9-17",
        },
    )
    assert result["network"]["purpose"] == "guest"
    assert result["wlan"]["is_guest"] is True
    assert result["wlan"]["schedule"] == "weekdays-9-17"
    assert result["firewall_rule"]["src_address"] == "10.0.90.0/24"


async def test_create_guest_network_validates_vlan(stub_server: FastMCP) -> None:
    # Refused by the input schema before the tool body runs.
    with pytest.raises(ValidationError, match="vlan_id"):
        await _call(
            stub_server,
            "create_guest_network",
            {"name": "X", "ssid": "X", "passphrase": "p", "vlan_id": 1},
        )


async def test_create_guest_network_rollback_on_wlan_failure(
    stub_settings: Settings, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_unifi.clients.unifi import UniFiError

    def boom(_payload: dict[str, Any]) -> dict[str, Any]:
        raise UniFiError("simulated WLAN failure")

    monkeypatch.setattr(stub_state, "create_wlan", boom)

    server = build_server(stub_settings, stub=stub_state)
    result = await _call(
        server,
        "create_guest_network",
        {
            "name": "Guest",
            "ssid": "GW",
            "passphrase": "p",
            "vlan_id": 91,
        },
    )
    assert "wlan" in result["error"].lower()
    # VLAN should be rolled back, leaving the seed (LAN + WAN).
    assert len(stub_state.list_networks()) == 2


async def test_create_guest_network_rollback_on_vlan_failure(
    stub_settings: Settings, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_unifi.clients.unifi import UniFiError

    def boom(_payload: dict[str, Any]) -> dict[str, Any]:
        raise UniFiError("simulated VLAN failure")

    monkeypatch.setattr(stub_state, "create_network", boom)

    server = build_server(stub_settings, stub=stub_state)
    result = await _call(
        server,
        "create_guest_network",
        {"name": "Guest", "ssid": "GW", "passphrase": "p", "vlan_id": 92},
    )
    assert "vlan" in result["error"].lower()
    assert result["rolled_back"] == []


# ---------------------------------------------------------------------------
# Composites — real
# ---------------------------------------------------------------------------


@respx.mock
async def test_real_provision_homelab_service_full_flow(real_server: FastMCP) -> None:
    # The lease step is an upsert: it looks the MAC up first and creates
    # only when the controller has no user record for it (issue #124).
    _mock_lease_network()
    respx.get(f"{BASE}/list/user").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.post(f"{BASE}/rest/user").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "lease1"}]})
    )
    respx.post(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "fw1"}]})
    )
    respx.post(f"{BASE}/rest/portforward").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "pf1"}]})
    )
    result = await _call(
        real_server,
        "provision_homelab_service",
        {
            "name": "Web",
            "mac": "aa:bb:cc:dd:ee:01",
            "ip": "192.168.1.99",
            "network_id": "n1",
            "ports": [80],
            "wan_expose": True,
        },
    )
    assert result["lease"]["_id"] == "lease1"
    assert result["firewall_rule"]["_id"] == "fw1"
    assert len(result["port_forwards"]) == 1


@respx.mock
async def test_real_provision_homelab_service_rolls_back_on_pf_failure(
    real_server: FastMCP,
) -> None:
    # The lease step is an upsert: it looks the MAC up first and creates
    # only when the controller has no user record for it (issue #124).
    _mock_lease_network()
    respx.get(f"{BASE}/list/user").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.post(f"{BASE}/rest/user").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "lease-x"}]})
    )
    respx.post(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "fw-x"}]})
    )
    respx.post(f"{BASE}/rest/portforward").mock(return_value=httpx.Response(500, text="boom"))
    fw_delete = respx.delete(f"{BASE}/rest/firewallrule/fw-x").mock(
        return_value=httpx.Response(200)
    )
    # Rollback clears the reservation with a PUT; a DELETE 404s on a real
    # controller (issue #124, item 3). The user record itself persists.
    lease_delete = respx.put(f"{BASE}/rest/user/lease-x").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "lease-x", "use_fixedip": False}]})
    )
    result = await _call(
        real_server,
        "provision_homelab_service",
        {
            "name": "Web",
            "mac": "aa:bb:cc:dd:ee:02",
            "ip": "192.168.1.97",
            "network_id": "n1",
            "ports": [80],
            "wan_expose": True,
        },
    )
    assert "error" in result
    assert fw_delete.called
    assert lease_delete.called


@respx.mock
async def test_real_create_guest_network_full_flow(real_server: FastMCP) -> None:
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "gn"}]})
    )
    respx.post(f"{BASE}/rest/wlanconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "gw"}]})
    )
    respx.post(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "gfw"}]})
    )
    result = await _call(
        real_server,
        "create_guest_network",
        {
            "name": "G",
            "ssid": "GS",
            "passphrase": "guestpass1",
            "vlan_id": 95,
        },
    )
    assert result["network"]["_id"] == "gn"
    assert result["wlan"]["_id"] == "gw"
    assert result["firewall_rule"]["_id"] == "gfw"


@respx.mock
async def test_real_quarantine_client(real_server: FastMCP) -> None:
    respx.post(f"{BASE}/cmd/stamgr").mock(
        return_value=httpx.Response(200, json={"data": [{"mac": "aa:bb:cc:00:00:01"}]})
    )
    result = await _call(
        real_server,
        "quarantine_client",
        {"mac": "aa:bb:cc:00:00:01", "reason": "test"},
    )
    assert result["quarantined"] is True


@respx.mock
async def test_real_quarantine_client_handles_error(real_server: FastMCP) -> None:
    respx.post(f"{BASE}/cmd/stamgr").mock(return_value=httpx.Response(500))
    result = await _call(
        real_server,
        "quarantine_client",
        {"mac": "aa:bb:cc:00:00:01", "reason": "test"},
    )
    assert "error" in result


# ---------------------------------------------------------------------------
# Write-path redaction
#
# Both composites take a ``passphrase`` and build a WLAN payload around it, so
# there are three separate places the caller's PSK reaches the transcript: the
# ``dry_run`` preview echoes the payload, the success response carries the
# record the controller echoed back, and the rollback response carries the same
# record under ``partial``. ``wlans`` had redacted all three since 0.19.2;
# these two tools had not.
#
# The stub backend rewrites ``x_passphrase`` to the sentinel inside
# ``create_wlan``, so a stub-mode test cannot tell redaction from stub
# behaviour. The created-record and rollback cases are therefore driven in
# real mode against a respx-mocked controller that echoes the passphrase back
# the way a real one does.
# ---------------------------------------------------------------------------

IOT_PSK = "iot-psk-do-not-leak"
GUEST_PSK = "guest-psk-do-not-leak"


async def test_create_iot_network_dry_run_redacts_passphrase(stub_server: FastMCP) -> None:
    result = await _call(
        stub_server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 55, "passphrase": IOT_PSK, "dry_run": True},
    )

    assert result["would_create"]["wlan"]["x_passphrase"] == "[REDACTED]"
    assert IOT_PSK not in json.dumps(result)
    # The rest of the predicted change set is intact — this is redaction of
    # one field, not a hollowed-out preview.
    assert result["would_create"]["wlan"]["security"] == "wpapsk"
    assert result["would_create"]["network"]["vlan"] == 55
    assert result["would_create"]["firewall_rule"]["action"] == "drop"


async def test_create_guest_network_dry_run_redacts_passphrase(stub_server: FastMCP) -> None:
    result = await _call(
        stub_server,
        "create_guest_network",
        {
            "name": "Guest",
            "ssid": "guest-wifi",
            "passphrase": GUEST_PSK,
            "vlan_id": 65,
            "dry_run": True,
        },
    )

    assert result["would_create"]["wlan"]["x_passphrase"] == "[REDACTED]"
    assert GUEST_PSK not in json.dumps(result)
    assert result["would_create"]["wlan"]["is_guest"] is True
    assert result["would_create"]["wlan"]["name"] == "guest-wifi"
    assert result["would_create"]["network"]["purpose"] == "guest"


def _echoing_wlanconf() -> None:
    """Mock ``POST /rest/wlanconf`` the way a real controller answers it.

    UniFi returns the stored record, and the stored record contains the
    passphrase that was just written. Tests that mock this endpoint with a
    bare ``{"_id": ...}`` cannot observe the leak at all.
    """

    def _echo(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        return httpx.Response(200, json={"data": [{"_id": "wlan-id", **payload}]})

    respx.post(f"{BASE}/rest/wlanconf").mock(side_effect=_echo)


@respx.mock
async def test_real_iot_network_redacts_created_wlan_record(real_server: FastMCP) -> None:
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "net-id", "name": "IoT"}]})
    )
    _echoing_wlanconf()
    respx.post(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "fw-id"}]})
    )

    result = await _call(
        real_server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 56, "passphrase": IOT_PSK},
    )

    assert result["wlan"]["x_passphrase"] == "[REDACTED]"
    assert IOT_PSK not in json.dumps(result)
    # Everything the caller needs to act on the result still comes through.
    assert result["wlan"]["_id"] == "wlan-id"
    assert result["network"]["_id"] == "net-id"
    assert result["firewall_rule"]["_id"] == "fw-id"


@respx.mock
async def test_real_guest_network_redacts_created_wlan_record(real_server: FastMCP) -> None:
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "gnet-id", "name": "Guest"}]})
    )
    _echoing_wlanconf()
    respx.post(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "gfw-id"}]})
    )

    result = await _call(
        real_server,
        "create_guest_network",
        {
            "name": "Guest",
            "ssid": "guest-wifi",
            "passphrase": GUEST_PSK,
            "vlan_id": 66,
        },
    )

    assert result["wlan"]["x_passphrase"] == "[REDACTED]"
    assert GUEST_PSK not in json.dumps(result)
    assert result["wlan"]["_id"] == "wlan-id"
    assert result["network"]["_id"] == "gnet-id"


@respx.mock
async def test_real_iot_network_rollback_partial_redacts_passphrase(
    real_server: FastMCP,
) -> None:
    """The rollback response carries the created WLAN under ``partial``.

    This is the emission point easiest to overlook, and the worst one to miss:
    it fires when something has gone wrong, which is exactly when the response
    gets pasted into an issue or a chat.
    """
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "rb-net"}]})
    )
    _echoing_wlanconf()
    respx.post(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(500, text="fw boom"))
    respx.delete(f"{BASE}/rest/wlanconf/wlan-id").mock(return_value=httpx.Response(200))
    respx.delete(f"{BASE}/rest/networkconf/rb-net").mock(return_value=httpx.Response(200))

    result = await _call(
        real_server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 57, "passphrase": IOT_PSK},
    )

    assert result["partial"]["wlan"]["x_passphrase"] == "[REDACTED]"
    assert IOT_PSK not in json.dumps(result)
    # The rollback report itself is still usable.
    assert result["partial"]["wlan"]["_id"] == "wlan-id"
    assert any(a.get("wlan") == "wlan-id" for a in result["rolled_back"])
    assert any(a.get("network") == "rb-net" for a in result["rolled_back"])


@respx.mock
async def test_real_guest_network_rollback_partial_redacts_passphrase(
    real_server: FastMCP,
) -> None:
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "grb-net"}]})
    )
    _echoing_wlanconf()
    respx.post(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(500, text="fw boom"))
    respx.delete(f"{BASE}/rest/wlanconf/wlan-id").mock(return_value=httpx.Response(200))
    respx.delete(f"{BASE}/rest/networkconf/grb-net").mock(return_value=httpx.Response(200))

    result = await _call(
        real_server,
        "create_guest_network",
        {
            "name": "Guest",
            "ssid": "guest-wifi",
            "passphrase": GUEST_PSK,
            "vlan_id": 67,
        },
    )

    assert result["partial"]["wlan"]["x_passphrase"] == "[REDACTED]"
    assert GUEST_PSK not in json.dumps(result)
    assert any(a.get("wlan") == "wlan-id" for a in result["rolled_back"])


# ---------------------------------------------------------------------------
# Unknown controller returns the envelope, never raises
# (review 2026-09-08, finding 6)
# ---------------------------------------------------------------------------


async def test_create_iot_network_unknown_controller_returns_envelope(
    stub_server: FastMCP,
) -> None:
    result = await _call(
        stub_server,
        "create_iot_network",
        {"name": "IoT", "vlan_id": 21, "passphrase": "iot-pass-1234", "controller": "nope"},
    )
    assert "Unknown controller" in result["error"]


async def test_create_guest_network_unknown_controller_returns_envelope(
    stub_server: FastMCP,
) -> None:
    result = await _call(
        stub_server,
        "create_guest_network",
        {
            "name": "Guest",
            "ssid": "Guest",
            "vlan_id": 22,
            "passphrase": "guest-pass-1234",
            "controller": "nope",
        },
    )
    assert "Unknown controller" in result["error"]


async def test_provision_homelab_service_unknown_controller_returns_envelope(
    stub_server: FastMCP,
) -> None:
    result = await _call(
        stub_server,
        "provision_homelab_service",
        {
            "name": "svc",
            "mac": "aa:bb:cc:dd:ee:ff",
            "ip": "10.0.1.50",
            "network_id": "x",
            "controller": "nope",
        },
    )
    assert "Unknown controller" in result["error"]


async def test_provision_homelab_service_for_a_known_client_upserts_the_lease(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """A client that has ever connected already has a user record, and the
    controller refuses a second one (issue #124, item 7). Provisioning it
    must reuse that record rather than fail at step one."""
    known = stub_state.clients[0]
    net_id = stub_state.list_networks()[0]["_id"]
    result = await _call(
        stub_server,
        "provision_homelab_service",
        {"name": "NAS", "mac": known["mac"], "ip": "192.168.1.90", "network_id": net_id},
    )
    assert "error" not in result, result
    assert result["lease"]["_id"] == known["_id"]
    assert any(lease["_id"] == known["_id"] for lease in stub_state.list_dhcp_leases())


# ---------------------------------------------------------------------------
# Rollback only undoes what the call did (finding C1)
# ---------------------------------------------------------------------------


async def test_provision_rollback_restores_a_reservation_that_existed_before(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """The NAS already holds a reservation. A provision that fails later must
    put its old values back, not clear it."""
    nas = next(u for u in stub_state.dhcp_leases if u["mac"] == "aa:bb:cc:00:00:03")
    before = dict(nas)
    stub_state.fail_next("create_firewall_rule", UniFiError("injected"))

    result = await _call(
        stub_server,
        "provision_homelab_service",
        {
            "name": "plex",
            "mac": "aa:bb:cc:00:00:03",
            "ip": "192.168.1.50",
            "network_id": stub_state.networks[0]["_id"],
            "ports": [32400],
        },
    )

    assert "firewall_rule" in result["error"]
    assert nas == before
    lease_action = next(a for a in result["rolled_back"] if "dhcp_lease" in a)
    assert lease_action["restored"] is True
    assert lease_action["restored_fields"] == ["fixed_ip", "name"]
    assert "deleted" not in lease_action


async def test_provision_rollback_on_a_known_client_clears_only_its_own_reservation(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """A known client with no reservation: rollback clears the reservation
    this call made, puts the client's name back, and says which keys it
    could not remove."""
    client = stub_state.clients[0]
    stub_state.fail_next("create_firewall_rule", UniFiError("injected"))

    result = await _call(
        stub_server,
        "provision_homelab_service",
        {
            "name": "plex",
            "mac": client["mac"],
            "ip": "192.168.1.51",
            "network_id": stub_state.networks[0]["_id"],
            "ports": [32400],
        },
    )

    assert "error" in result
    assert all(u["mac"] != client["mac"] for u in stub_state.list_dhcp_leases())
    assert client["name"] == "Pete's MacBook"
    lease_action = next(a for a in result["rolled_back"] if "dhcp_lease" in a)
    assert lease_action["not_restored"] == ["fixed_ip", "network_id"]


# ---------------------------------------------------------------------------
# Inputs are checked before the first write; a policy-body error rolls back
# (finding C2)
# ---------------------------------------------------------------------------


async def test_zone_based_provision_with_a_bad_port_writes_nothing(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    stub_state.zone_firewall.migrate()
    before = [dict(u) for u in stub_state.list_dhcp_leases()]
    result = await _call(
        stub_server,
        "provision_homelab_service",
        {
            "name": "svc",
            "mac": "de:ad:be:ef:00:01",
            "ip": "192.168.1.77",
            "network_id": stub_state.networks[0]["_id"],
            "ports": [70000],
        },
    )
    assert "70000" in result["error"]
    assert [dict(u) for u in stub_state.list_dhcp_leases()] == before


@pytest.mark.parametrize("dry_run", [False, True])
async def test_provision_with_a_bad_ip_is_refused_up_front(
    stub_server: FastMCP, stub_state: StubState, dry_run: bool
) -> None:
    before = [dict(u) for u in stub_state.list_dhcp_leases()]
    result = await _call(
        stub_server,
        "provision_homelab_service",
        {
            "name": "svc",
            "mac": "de:ad:be:ef:00:01",
            "ip": "192.168.1.300",
            "network_id": stub_state.networks[0]["_id"],
            "dry_run": dry_run,
        },
    )
    assert "not an IPv4 address" in result["error"]
    assert [dict(u) for u in stub_state.list_dhcp_leases()] == before


@pytest.mark.parametrize("tool", ["create_iot_network", "create_guest_network"])
async def test_zone_based_isolation_with_a_bad_main_lan_writes_nothing(
    stub_server: FastMCP, stub_state: StubState, tool: str
) -> None:
    stub_state.zone_firewall.migrate()
    counts = (len(stub_state.networks), len(stub_state.wlans))
    args: dict[str, Any] = {
        "name": "iot",
        "vlan_id": 50,
        "passphrase": "hunter2hunter2",
        "main_lan_subnet": "192.168.1.0/24 lan",
    }
    if tool == "create_guest_network":
        args["ssid"] = "guest-wifi"
    result = await _call(stub_server, tool, args)
    assert "not an IPv4 subnet" in result["error"]
    assert (len(stub_state.networks), len(stub_state.wlans)) == counts


@pytest.mark.parametrize("tool", ["create_iot_network", "create_guest_network"])
async def test_policy_body_error_rolls_back_the_isolation_composites(
    stub_server: FastMCP,
    stub_state: StubState,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
) -> None:
    """``PolicyBodyError`` is a ``ValueError``; it used to escape the
    ``except UniFiError`` and leave the new SSID broadcasting."""

    async def _refuse(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise PolicyBodyError("not an address, subnet or range")

    monkeypatch.setattr(composites, "isolation_policy", _refuse)
    stub_state.zone_firewall.migrate()
    counts = (len(stub_state.networks), len(stub_state.wlans))
    args: dict[str, Any] = {"name": "iot", "vlan_id": 50, "passphrase": "hunter2hunter2"}
    if tool == "create_guest_network":
        args["ssid"] = "guest-wifi"

    result = await _call(stub_server, tool, args)

    assert "firewall_policy" in result["error"]
    assert {next(iter(a.keys() - {"deleted"})) for a in result["rolled_back"]} == {
        "wlan",
        "network",
    }
    assert (len(stub_state.networks), len(stub_state.wlans)) == counts


async def test_policy_body_error_rolls_back_provision(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _refuse(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise PolicyBodyError("port 0 out of range (1-65535)")

    monkeypatch.setattr(composites, "service_policy", _refuse)
    stub_state.zone_firewall.migrate()
    before = [dict(u) for u in stub_state.list_dhcp_leases()]

    result = await _call(
        stub_server,
        "provision_homelab_service",
        {
            "name": "svc",
            "mac": "de:ad:be:ef:00:01",
            "ip": "192.168.1.77",
            "network_id": stub_state.networks[0]["_id"],
            "ports": [8080],
        },
    )

    assert "firewall_policy" in result["error"]
    assert [dict(u) for u in stub_state.list_dhcp_leases()] == before


# ---------------------------------------------------------------------------
# The trusted subnet must be a network on the site (finding C4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("tool", ["create_iot_network", "create_guest_network"])
async def test_isolation_toward_a_subnet_no_network_uses_is_refused(
    stub_server: FastMCP, stub_state: StubState, tool: str, dry_run: bool
) -> None:
    """The site's LAN is 192.168.86.0/24, so the default 192.168.1.0/24
    isolates nothing. Refuse, and name the subnets that do exist."""
    stub_state.networks[0]["ip_subnet"] = "192.168.86.1/24"
    counts = (len(stub_state.networks), len(stub_state.wlans), len(stub_state.firewall_rules))
    args: dict[str, Any] = {
        "name": "iot",
        "vlan_id": 50,
        "passphrase": "hunter2hunter2",
        "dry_run": dry_run,
    }
    if tool == "create_guest_network":
        args["ssid"] = "guest-wifi"

    result = await _call(stub_server, tool, args)

    assert "overlaps no network" in result["error"]
    assert "192.168.86.0/24" in result["error"]
    assert (
        len(stub_state.networks),
        len(stub_state.wlans),
        len(stub_state.firewall_rules),
    ) == counts


async def test_iot_without_isolation_skips_the_main_lan_check(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    stub_state.networks[0]["ip_subnet"] = "192.168.86.1/24"
    result = await _call(
        stub_server,
        "create_iot_network",
        {"name": "iot", "vlan_id": 50, "passphrase": "hunter2hunter2", "isolate": False},
    )
    assert "error" not in result, result


# ---------------------------------------------------------------------------
# Derived subnets are validated (finding C12)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("tool", ["create_iot_network", "create_guest_network"])
async def test_vlan_id_that_breaks_the_subnet_template_is_refused(
    stub_server: FastMCP, stub_state: StubState, tool: str, dry_run: bool
) -> None:
    counts = (len(stub_state.networks), len(stub_state.wlans))
    args: dict[str, Any] = {
        "name": "iot",
        "vlan_id": 300,
        "passphrase": "hunter2hunter2",
        "dry_run": dry_run,
    }
    if tool == "create_guest_network":
        args["ssid"] = "guest-wifi"
    result = await _call(stub_server, tool, args)
    assert "10.0.300.1/24" in result["error"]
    assert "IOT_SUBNET_TEMPLATE" in result["error"]
    assert (len(stub_state.networks), len(stub_state.wlans)) == counts


# ---------------------------------------------------------------------------
# audit_open_ports (finding C11)
# ---------------------------------------------------------------------------


async def test_audit_reports_a_wan_accept_rule_that_also_admits_new_connections(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    stub_state.firewall_rules.append(
        {
            "_id": "ssh-in",
            "name": "SSH in",
            "ruleset": "WAN_IN",
            "action": "accept",
            "enabled": True,
            "protocol": "tcp",
            "dst_port": "22",
            "state_new": True,
            "state_established": True,
            "state_related": True,
        }
    )
    result = await _call(stub_server, "audit_open_ports")
    names = [r["name"] for r in result["wan_accept_rules"]]
    assert names == ["SSH in"]  # the seeded established/related rule stays filtered


@respx.mock
async def test_real_iot_network_does_not_roll_back_around_an_unknown_outcome(
    real_server: FastMCP,
) -> None:
    """The WLAN POST timed out after sending: it may exist, pointing at the network.

    Deleting the network would leave that SSID pointing at nothing while the
    report said "rolled back". Nothing is undone, and the envelope names what
    exists and what may.
    """
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "uk-net"}]})
    )
    respx.post(f"{BASE}/rest/wlanconf").mock(side_effect=httpx.ReadTimeout("read timed out"))
    net_delete = respx.delete(f"{BASE}/rest/networkconf/uk-net").mock(
        return_value=httpx.Response(200)
    )
    result = await _call(
        real_server, "create_iot_network", {"name": "IoT", "vlan_id": 41, "passphrase": "pp-1"}
    )
    assert result["outcome_unknown"] == "wlan"
    assert "outcome is unknown" in result["error"]
    assert result["rolled_back"] == []
    assert result["rollback_complete"] is False
    assert result["partial"]["network"]["_id"] == "uk-net"
    assert not net_delete.called


@respx.mock
async def test_real_iot_network_rolls_back_when_the_write_never_connected(
    real_server: FastMCP,
) -> None:
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "ct-net"}]})
    )
    respx.post(f"{BASE}/rest/wlanconf").mock(side_effect=httpx.ConnectTimeout("no route"))
    net_delete = respx.delete(f"{BASE}/rest/networkconf/ct-net").mock(
        return_value=httpx.Response(200)
    )
    result = await _call(
        real_server, "create_iot_network", {"name": "IoT", "vlan_id": 42, "passphrase": "pp-2"}
    )
    assert "outcome_unknown" not in result
    assert net_delete.called
    assert result["rollback_complete"] is True


@respx.mock
async def test_real_iot_network_says_when_rollback_left_something(
    real_server: FastMCP,
) -> None:
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "lf-net"}]})
    )
    respx.post(f"{BASE}/rest/wlanconf").mock(return_value=httpx.Response(500, text="boom"))
    respx.delete(f"{BASE}/rest/networkconf/lf-net").mock(return_value=httpx.Response(500))
    result = await _call(
        real_server, "create_iot_network", {"name": "IoT", "vlan_id": 43, "passphrase": "pp-3"}
    )
    assert result["rollback_complete"] is False
    assert any(a.get("deleted") is False for a in result["rolled_back"])


@respx.mock
async def test_real_iot_network_counts_an_unaddressable_create_as_left_behind(
    real_server: FastMCP,
) -> None:
    """A VLAN that landed with no id cannot be rolled back, and the envelope says so."""
    _mock_default_apgroups()
    _mock_lan_networks()
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"name": "IoT"}]})
    )
    result = await _call(
        real_server, "create_iot_network", {"name": "IoT", "vlan_id": 44, "passphrase": "pp-4"}
    )
    assert "no _id returned" in result["error"]
    assert result["rollback_complete"] is False
