"""Sanity tests for tool descriptions (Phase 2 Part C).

These are regression nets, not content judges. They assert the structural
guarantees that LLM tool selection depends on:

* every tool has a non-empty description
* descriptions are at least 50 characters (no terse one-liners)
* every destructive tool's description mentions ``dry_run``
* every composite (rolls back on partial failure) mentions ``Rollback``

Description prose itself is reviewed by humans; this test only catches drift
when a future tool slips through without the new pattern.
"""

from __future__ import annotations

from typing import Any

import pytest

from mcp_unifi.config import Settings
from mcp_unifi.server import build_server

# Mirror of scripts/compare_schemas.py::DESTRUCTIVE_TOOLS. Kept in sync with
# any new mutating tool added to the network module.
DESTRUCTIVE_TOOLS: frozenset[str] = frozenset(
    {
        # vlans
        "create_vlan",
        "update_vlan",
        "delete_vlan",
        # wlans
        "create_wlan",
        "update_wlan",
        "delete_wlan",
        # firewall
        "create_firewall_rule",
        "update_firewall_rule",
        "delete_firewall_rule",
        # zone-based firewall policies (Integration API)
        "create_firewall_policy",
        "update_firewall_policy",
        "delete_firewall_policy",
        # firewall groups
        "create_firewall_group",
        "update_firewall_group",
        "delete_firewall_group",
        # static routes
        "create_route",
        "update_route",
        "delete_route",
        # traffic rules (v2)
        "create_traffic_rule",
        "update_traffic_rule",
        "toggle_traffic_rule",
        # traffic routes (v2)
        "update_traffic_route",
        "toggle_traffic_route",
        # content filtering (v2 DNS)
        "update_content_filter",
        "delete_content_filter",
        # dynamic DNS
        "create_dynamic_dns",
        "update_dynamic_dns",
        "delete_dynamic_dns",
        # port profiles
        "create_port_profile",
        "update_port_profile",
        "delete_port_profile",
        # dhcp
        "create_static_dhcp_lease",
        "update_static_dhcp_lease",
        "delete_static_dhcp_lease",
        # port forwards
        "create_port_forward",
        "update_port_forward",
        "delete_port_forward",
        # clients
        "block_client",
        "unblock_client",
        "reconnect_client",
        "update_clients",
        # devices
        "restart_device",
        "locate_device",
        "set_port_state",
        "set_radio_tx_power",
        "set_radio_min_rssi",
        "set_radio_channel",
        "rename_device",
        "set_device_led",
        "set_etherlighting",
        "set_etherlighting_colors",
        "set_device_screen",
        "set_screen_defaults",
        # ipv6
        "set_wan_ipv6",
        "set_lan_ipv6",
        # composites
        "create_iot_network",
        "create_guest_network",
        "provision_homelab_service",
        "quarantine_client",
        # Phase 2 destructive
        "restore_config",
        # Phase 3 destructive (Protect)
        "set_camera_recording_mode",
        "set_camera_privacy_mode",
        "set_motion_sensitivity",
        "set_chime_ring",
        "provision_camera",
        # Phase 4 destructive (UCG-Fiber security/VPN settings)
        "set_guest_portal",
        "set_mdns_services",
        "set_threat_management",
        "create_honeypot",
        "delete_honeypot",
        "set_teleport_enabled",
        # Rolling firmware update (one approval for the whole plan)
        "start_firmware_update",
    }
)

#: Tools that wrap multiple sub-steps with rollback semantics. Their
#: descriptions must explain what rolls back and in what order.
COMPOSITE_TOOLS: frozenset[str] = frozenset(
    {
        "create_iot_network",
        "create_guest_network",
        "provision_homelab_service",
        "quarantine_client",
        "restore_config",
        "provision_camera",
    }
)

MIN_DESCRIPTION_LEN = 50

#: Every client pays for every description in ``tools/list`` on every session.
#: These caps keep long reference text in the docs site, where
#: ``restore_config``'s full plan rules already live. Raise them only for text
#: an agent needs in order to act safely.
MAX_DESCRIPTION_LEN = 2200
MAX_AVERAGE_DESCRIPTION_LEN = 520
#: Parameter descriptions ride in ``inputSchema`` on the same ``tools/list``, so
#: prose moved below ``Args:`` must not escape the budget.
MAX_PARAM_DESCRIPTION_LEN = 300


@pytest.fixture(scope="module")
def all_tools() -> list[dict[str, Any]]:
    """Build the server in stub mode with every module enabled, list every tool.

    Protect and Access are enabled explicitly so the allowlists and the
    length budget below see their tools alongside Network's.
    """
    import asyncio
    import os

    prior = os.environ.get("MCP_UNIFI_MODULES_ENABLED")
    os.environ["MCP_UNIFI_MODULES_ENABLED"] = "network,protect,access"
    try:
        settings = Settings(stub_mode=True, log_format="text", mcp_transport="stdio")
        server = build_server(settings)
    finally:
        if prior is None:
            os.environ.pop("MCP_UNIFI_MODULES_ENABLED", None)
        else:
            os.environ["MCP_UNIFI_MODULES_ENABLED"] = prior

    async def _list() -> list[Any]:
        tools_obj = await server.list_tools()
        return list(tools_obj.values()) if isinstance(tools_obj, dict) else list(tools_obj)

    tools = asyncio.run(_list())
    return [
        {
            "name": getattr(t, "name", None) or getattr(t, "key", "<unknown>"),
            "description": (getattr(t, "description", "") or "").strip(),
            "params": {
                key: (prop.get("description") or "")
                for key, prop in (getattr(t, "parameters", None) or {})
                .get("properties", {})
                .items()
            },
        }
        for t in tools
    ]


def test_every_tool_has_a_description(all_tools: list[dict[str, Any]]) -> None:
    """No tool may ship without a description (FastMCP would surface ``None``)."""
    missing = [t["name"] for t in all_tools if not t["description"]]
    assert not missing, f"Tools missing a description: {missing}"


def test_descriptions_meet_minimum_length(all_tools: list[dict[str, Any]]) -> None:
    """Catch terse one-liners that haven't been migrated to the new pattern."""
    too_short = [
        (t["name"], len(t["description"]))
        for t in all_tools
        if len(t["description"]) < MIN_DESCRIPTION_LEN
    ]
    assert not too_short, f"Descriptions shorter than {MIN_DESCRIPTION_LEN} chars: {too_short}"


def test_descriptions_stay_within_the_token_budget(all_tools: list[dict[str, Any]]) -> None:
    """No single description, and not the surface on average, grows unbounded."""
    too_long = [
        (t["name"], len(t["description"]))
        for t in all_tools
        if len(t["description"]) > MAX_DESCRIPTION_LEN
    ]
    assert not too_long, f"Descriptions longer than {MAX_DESCRIPTION_LEN} chars: {too_long}"
    average = sum(len(t["description"]) for t in all_tools) / len(all_tools)
    assert average <= MAX_AVERAGE_DESCRIPTION_LEN, (
        f"Average description is {average:.0f} chars, over {MAX_AVERAGE_DESCRIPTION_LEN}"
    )
    long_params = [
        (t["name"], key, len(text))
        for t in all_tools
        for key, text in t["params"].items()
        if len(text) > MAX_PARAM_DESCRIPTION_LEN
    ]
    assert not long_params, (
        f"Parameter descriptions longer than {MAX_PARAM_DESCRIPTION_LEN} chars: {long_params}"
    )


def test_destructive_tools_mention_dry_run(all_tools: list[dict[str, Any]]) -> None:
    """Every mutating tool must surface the dry_run safety net in its description."""
    by_name = {t["name"]: t["description"] for t in all_tools}
    missing = []
    for name in sorted(DESTRUCTIVE_TOOLS):
        desc = by_name.get(name, "")
        if "dry_run" not in desc:
            missing.append(name)
    assert not missing, f"Destructive tools that don't mention dry_run in description: {missing}"


def test_composite_tools_mention_rollback(all_tools: list[dict[str, Any]]) -> None:
    """Every composite must explain its rollback contract."""
    by_name = {t["name"]: t["description"] for t in all_tools}
    missing = []
    for name in sorted(COMPOSITE_TOOLS):
        desc = by_name.get(name, "")
        if "Rollback" not in desc and "rollback" not in desc and "rolled back" not in desc:
            missing.append(name)
    assert not missing, f"Composite tools that don't mention rollback in description: {missing}"


def test_no_unknown_destructive_tools(all_tools: list[dict[str, Any]]) -> None:
    """If a new mutating tool ships, this test forces an update to ``DESTRUCTIVE_TOOLS``.

    Any tool whose name starts with ``create_``, ``update_``, ``delete_``,
    ``block_``, ``unblock_``, ``restart_``, ``locate_``, ``set_``,
    ``reconnect_``, ``quarantine_``, ``provision_``, or ``restore_`` is
    presumed destructive and must be allowlisted.
    """
    destructive_prefixes = (
        "create_",
        "update_",
        "delete_",
        "toggle_",
        "block_",
        "unblock_",
        "restart_",
        "locate_",
        "set_",
        "reconnect_",
        "quarantine_",
        "provision_",
        "restore_",
    )
    presumed_destructive = {
        t["name"] for t in all_tools if t["name"].startswith(destructive_prefixes)
    }
    missing = sorted(presumed_destructive - DESTRUCTIVE_TOOLS)
    assert not missing, (
        f"Tools that look destructive but aren't in DESTRUCTIVE_TOOLS: "
        f"{missing}. Add them to the allowlist (and to "
        f"scripts/compare_schemas.py::DESTRUCTIVE_TOOLS)."
    )
