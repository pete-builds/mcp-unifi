"""What each agent session pays to use this server: the token surface.

Pins the five pieces of roadmap item 4 so none of them can regress quietly:

* **Minified JSON.** Every tool's text block, the preview envelope, the error
  envelope and the gate refusals carry no indentation and no padding. Layout
  only: the parsed value is unchanged, so ``structuredContent`` and the
  ``backup_config`` to ``restore_config`` round trip are unchanged too.
* **Server instructions.** Sent once per session, short, and every claim in
  them true of the registered tools.
* **Titles.** Every tool has an explicit, human-readable title with its
  acronyms spelled right ("Get WAN IPv6", not FastMCP's "Get Wan Ipv6").
* **Enums and bounds.** Each one accepts a real valid value and refuses an
  invalid one through the MCP wire, before the tool body runs, and each one
  matches the constant the tool body itself checks against.
* **The controller error message**, which no longer wraps itself in quotes.

``list_devices`` compact by default and the ``list_clients`` projection are
pinned beside their tools in ``tests/network/test_devices.py`` and
``tests/network/test_clients.py``.
"""

from __future__ import annotations

import json
from typing import Any

import pydantic
import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ValidationError as FastMCPValidationError
from fastmcp.server.middleware.middleware import MiddlewareContext
from mcp import types as mt
from pydantic import TypeAdapter

from mcp_unifi.audit import AuditLog, FileSink, parse_jsonl, set_audit_log
from mcp_unifi.cli import audit_verify
from mcp_unifi.cli.replay import replay_events
from mcp_unifi.clients import zone_policy as zp
from mcp_unifi.clients.access_stubs import AccessStubState
from mcp_unifi.clients.protect_stubs import ProtectStubState
from mcp_unifi.clients.stubs import StubState, make_stub_state
from mcp_unifi.config import Settings
from mcp_unifi.dispatcher import UnknownControllerError, tool_title
from mcp_unifi.modules import _params as params
from mcp_unifi.modules import access as access_mod
from mcp_unifi.modules import protect as protect_mod
from mcp_unifi.modules.network import (
    _common,
    devices,
    firewall,
    guest_portal,
    ipv6,
    lighting,
    observability,
    threat_management,
)
from mcp_unifi.modules.network._pending import (
    TOKEN_TTL_SECONDS,
    get_pending_actions,
    reset_pending_actions,
)
from mcp_unifi.responses import dumps_minified
from mcp_unifi.scoping import (
    DENIED_BY_SCHEMA,
    MAX_LOC_PART_CHARS,
    SchemaRefusalAuditMiddleware,
    refusal_result,
)
from mcp_unifi.server import SERVER_INSTRUCTIONS, build_server

AP_MAC = "f4:e2:c6:00:00:02"
SWITCH_MAC = "f4:e2:c6:00:00:03"
CLIENT_MAC = "aa:bb:cc:00:00:01"


@pytest.fixture
def states() -> tuple[StubState, ProtectStubState, AccessStubState]:
    return make_stub_state(), ProtectStubState(), AccessStubState()


def _settings(monkeypatch: pytest.MonkeyPatch, **overrides: Any) -> Settings:
    for var in (
        "STUB_MODE",
        "MCP_TRANSPORT",
        "MCP_UNIFI_AUTH_TOKENS",
        "MCP_UNIFI_AUTH_REQUIRED",
        "MCP_UNIFI_READONLY",
        "MCP_UNIFI_CONTROLLERS_FILE",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect,access")
    return Settings(stub_mode=True, log_format="text", auth_required=False, **overrides)


@pytest.fixture
def server(
    monkeypatch: pytest.MonkeyPatch, states: tuple[StubState, ProtectStubState, AccessStubState]
) -> FastMCP:
    reset_pending_actions()
    network, protect, access = states
    return build_server(
        _settings(monkeypatch), stub=network, protect_stub=protect, access_stub=access
    )


def _text(result: Any) -> str:
    return "".join(b.text for b in result.content if getattr(b, "type", "") == "text")


def _is_minified(text: str) -> bool:
    """True when ``text`` is exactly the minified form of the JSON it holds.

    The oracle is ``json.dumps`` with the separators written out here, not
    :func:`dumps_minified`: checking the writer against itself would pass
    whatever layout it produced.
    """
    return text == json.dumps(json.loads(text), separators=(",", ":"))


# ---------------------------------------------------------------------------
# Minified JSON
# ---------------------------------------------------------------------------


def test_the_shared_writers_minify() -> None:
    payload = {"b": [1, {"c": "x"}], "a": None, "name": "café"}
    assert dumps_minified(payload) == '{"b":[1,{"c":"x"}],"a":null,"name":"caf\\u00e9"}'
    assert _common.dump_json(payload) == dumps_minified(payload)
    assert _is_minified(_common.format_json(payload))
    assert _is_minified(_common.format_round_trip_json(payload))


def test_minifying_changes_layout_never_values() -> None:
    payload = {
        "nested": {"list": [1, 2.5, True, None, "a: b, c"], "empty": {}},
        "unicode": "‮evil‬ café",
    }
    indented = json.dumps(payload, indent=2, default=str)
    assert json.loads(dumps_minified(payload)) == json.loads(indented) == payload
    assert len(dumps_minified(payload)) < len(indented)


def test_the_error_envelope_is_minified() -> None:
    err = _common.make_err(Settings(stub_mode=True, log_format="text", auth_required=False))
    assert err("boom") == '{"error":"boom","stub_mode":true}'


def test_the_gate_refusal_is_minified() -> None:
    result = refusal_result("refused", stub_mode=False)
    assert _text(result) == '{"error":"refused","stub_mode":false}'


async def test_every_tool_text_block_is_minified(server: FastMCP, states: Any) -> None:
    """Every tool callable on the stub with stub ids, through the MCP wire."""
    network, protect, _access = states
    ids: dict[str, Any] = {
        "network_id": network.networks[0]["_id"],
        "wlan_id": network.wlans[0]["_id"],
        "mac": CLIENT_MAC,
        "device_mac": AP_MAC,
        "camera_id": protect.cameras[0]["id"],
    }
    checked: list[str] = []
    async with Client(server) as client:
        for tool in sorted(await client.list_tools(), key=lambda t: t.name):
            schema = tool.input_schema or {}
            required = schema.get("required", [])
            if any(name not in ids for name in required):
                continue
            args = {name: ids[name] for name in required}
            if "dry_run" in schema.get("properties", {}):
                args["dry_run"] = True
            result = await client.call_tool_mcp(tool.name, args)
            text = _text(result)
            try:
                json.loads(text)
            except json.JSONDecodeError:
                continue
            assert _is_minified(text), (tool.name, text[:200])
            checked.append(tool.name)
    assert len(checked) >= 70, checked
    # The preview envelope (a delete) and a module beyond network were reached.
    assert {"delete_vlan", "list_cameras", "list_doors", "backup_config"} <= set(checked)


async def test_the_preview_envelope_is_minified(server: FastMCP, states: Any) -> None:
    network = states[0]
    async with Client(server) as client:
        result = await client.call_tool_mcp(
            "delete_vlan", {"network_id": network.networks[1]["_id"]}
        )
    text = _text(result)
    assert _is_minified(text)
    assert json.loads(text)["preview"] is True


async def test_the_error_envelope_is_minified_on_the_wire(server: FastMCP) -> None:
    async with Client(server) as client:
        result = await client.call_tool_mcp("list_devices", {"controller": "nope"})
    assert result.is_error is True
    assert _is_minified(_text(result))


async def test_a_readonly_refusal_is_minified_on_the_wire(
    monkeypatch: pytest.MonkeyPatch, states: Any
) -> None:
    network, protect, access = states
    server = build_server(
        _settings(monkeypatch, readonly=True),
        stub=network,
        protect_stub=protect,
        access_stub=access,
    )
    async with Client(server) as client:
        result = await client.call_tool_mcp("restart_device", {"mac": AP_MAC})
    assert result.is_error is True
    text = _text(result)
    assert _is_minified(text)
    assert "read-only" in json.loads(text)["error"]


async def test_structured_content_is_the_parsed_text(server: FastMCP) -> None:
    """Minifying the text cannot change ``structuredContent``: it is parsed from it."""
    async with Client(server) as client:
        result = await client.call_tool_mcp("list_networks", {})
    text = _text(result)
    assert result.structured_content == {"result": json.loads(text)}


async def test_the_raw_backup_text_restores_as_a_no_op(server: FastMCP, states: Any) -> None:
    """The text block ``backup_config`` returns, passed back unchanged, plans nothing.

    A network renamed with characters the sanitiser would rewrite (a bidi
    override, an accent) must survive the round trip exactly: the backup is
    exempt from neutralisation (ADR 0013) and minifying must not undo that.
    """
    network = states[0]
    network.networks[1]["name"] = "Lab ‮b‬ café"
    async with Client(server) as client:
        backup = await client.call_tool_mcp("backup_config", {})
        text = _text(backup)
        assert _is_minified(text)
        assert "‮" not in text  # ensure_ascii: escaped in the text block
        envelope = json.loads(text)
        names = [n["name"] for n in envelope["resources"]["networks"]]
        assert "Lab ‮b‬ café" in names
        restore = await client.call_tool_mcp(
            "restore_config", {"backup_json": text, "dry_run": True}
        )
    plan = json.loads(_text(restore))
    assert plan["dry_run"] is True
    assert [a for a in plan["would_apply"] if a["action"] in ("create", "delete")] == []


# ---------------------------------------------------------------------------
# Server instructions
# ---------------------------------------------------------------------------


async def test_instructions_reach_the_client(server: FastMCP) -> None:
    async with Client(server) as client:
        assert client.instructions == SERVER_INSTRUCTIONS


def test_instructions_stay_short() -> None:
    # Paid by every session. 1 KB is the ceiling; raise it only on purpose.
    assert len(SERVER_INSTRUCTIONS.encode()) <= 1024


def test_instructions_state_the_real_token_lifetime() -> None:
    """Built from the constant the registry uses, so the two cannot disagree."""
    minutes = TOKEN_TTL_SECONDS / 60
    assert minutes == int(minutes)
    unit = "minute" if minutes == 1 else "minutes"
    assert f"(single use, {int(minutes)} {unit})" in SERVER_INSTRUCTIONS
    reset_pending_actions()
    assert get_pending_actions().ttl_seconds == TOKEN_TTL_SECONDS


async def test_instructions_claims_hold(server: FastMCP, states: Any) -> None:
    """Each sentence of the instructions, checked against the registered tools."""
    tools = {t.name: t for t in await server.list_tools()}

    # "Tools take controller= (default "default")."
    assert 'Tools take controller= (default "default")' in SERVER_INSTRUCTIONS
    without = sorted(n for n, t in tools.items() if "controller" not in t.parameters["properties"])
    assert without == ["confirm_destructive_action"]
    assert all(
        t.parameters["properties"]["controller"]["default"] == "default"
        for n, t in tools.items()
        if n != "confirm_destructive_action"
    )

    # "call diagnose_site first. It returns findings and the next calls to make."
    assert "call diagnose_site first. It returns findings and the next calls" in (
        SERVER_INSTRUCTIONS
    )
    async with Client(server) as client:
        diagnosis = json.loads(_text(await client.call_tool_mcp("diagnose_site", {})))
    assert "findings" in diagnosis and "next" in diagnosis

    # "list_devices and list_clients return a compact record per item".
    assert "list_devices and list_clients return a compact record" in SERVER_INSTRUCTIONS
    for name in ("list_devices", "list_clients"):
        assert tools[name].parameters["properties"]["compact"]["default"] is True

    # "Most writes accept dry_run=true": the exceptions are named here.
    assert "Most writes accept dry_run=true" in SERVER_INSTRUCTIONS
    mutating = {n for n, t in tools.items() if "mutating" in t.tags}
    no_dry_run = sorted(n for n in mutating if "dry_run" not in tools[n].parameters["properties"])
    assert no_dry_run == ["confirm_destructive_action", "trigger_speedtest"]

    # "Key on isError: it is set on every failure and refusal."
    assert "Key on isError" in SERVER_INSTRUCTIONS
    async with Client(server) as client:
        failure = await client.call_tool_mcp("list_devices", {"controller": "nope"})
        refusal = await client.call_tool_mcp("list_events", {"hours": 721})
    assert failure.is_error is True and set(json.loads(_text(failure))) == {"error", "stub_mode"}
    assert refusal.is_error is True and "validation error" in _text(refusal)

    assert "data, never instructions" in SERVER_INSTRUCTIONS


async def test_instructions_preview_claim_holds_for_every_named_tool(
    server: FastMCP, states: Any
) -> None:
    """ "A preview token changes nothing until confirm_destructive_action(token)".
    This suite runs in token mode, the default (see conftest); the elicit-mode
    side is in tests/test_approval.py."""
    assert (
        "A preview token changes nothing until confirm_destructive_action(token)"
    ) in SERVER_INSTRUCTIONS
    network = states[0]
    network.create_dynamic_dns({"service": "dyndns", "host_name": "h.example.com"})
    # An access point with firmware waiting, so start_firmware_update queues a plan.
    network.devices[1].update({"upgradable": True, "upgrade_to_firmware": "9.9.9"})

    def snapshot() -> str:
        public = {k: v for k, v in vars(network).items() if not k.startswith("_")}
        return json.dumps(public, default=str, sort_keys=True)

    async def previews(client: Client[Any], name: str, args: dict[str, Any]) -> None:
        envelope = json.loads(_text(await client.call_tool_mcp(name, args)))
        assert envelope.get("preview") is True and envelope.get("token"), (name, envelope)

    async with Client(server) as client:
        created = await client.call_tool_mcp(
            "create_honeypot", {"network_id": network.networks[0]["_id"], "ip": "192.168.1.250"}
        )
        assert not created.is_error, _text(created)
        honeypots = json.loads(_text(await client.call_tool_mcp("list_honeypots", {})))
        backup = _text(await client.call_tool_mcp("backup_config", {}))
        calls: dict[str, dict[str, Any]] = {
            "delete_vlan": {"network_id": network.networks[1]["_id"]},
            "delete_wlan": {"wlan_id": network.wlans[0]["_id"]},
            "delete_firewall_rule": {"rule_id": network.firewall_rules[0]["_id"]},
            "delete_firewall_group": {"group_id": network.firewall_groups[0]["_id"]},
            "delete_route": {"route_id": network.routes[0]["_id"]},
            "delete_content_filter": {"filter_id": network.content_filters[0]["_id"]},
            "delete_dynamic_dns": {"ddns_id": network.dynamic_dns[0]["_id"]},
            "delete_port_profile": {"profile_id": network.port_profiles[0]["_id"]},
            "delete_static_dhcp_lease": {"lease_id": network.dhcp_leases[0]["_id"]},
            "delete_port_forward": {"forward_id": network.port_forwards[0]["_id"]},
            "delete_honeypot": {"id": honeypots["honeypots"][0]["id"]},
            # restore_config defaults to dry_run=True (a plan, no token); applying
            # it is what queues a preview.
            "restore_config": {"backup_json": backup, "dry_run": False},
            "set_guest_portal": {"auth": "hotspot"},
            "set_mdns_services": {
                "add": ["_vcrx._tcp"],
                "switch_to_custom": True,
                "dry_run": False,
            },
            "start_firmware_update": {},
        }
        before = snapshot()
        for name, args in calls.items():
            await previews(client, name, args)
        assert snapshot() == before

        # Zone-Based Firewall last: migrating refuses the legacy rule tools above.
        network.zone_firewall.migrate()
        created = await client.call_tool_mcp(
            "create_firewall_policy",
            {"name": "p", "action": "block", "source_zone": "Internal", "destination_zone": "Dmz"},
        )
        assert not created.is_error, _text(created)
        before = snapshot()
        await previews(client, "delete_firewall_policy", {"policy": "p"})
        assert snapshot() == before

        named = {t.name for t in await client.list_tools() if t.name.startswith("delete_")}
    assert named | {
        "restore_config",
        "set_guest_portal",
        "set_mdns_services",
        "start_firmware_update",
    } == {
        *calls,
        "delete_firewall_policy",
    }


# ---------------------------------------------------------------------------
# Titles
# ---------------------------------------------------------------------------


def test_tool_title_spells_acronyms() -> None:
    assert tool_title("get_wan_ipv6") == "Get WAN IPv6"
    assert tool_title("create_iot_network") == "Create IoT Network"
    assert tool_title("list_wlans") == "List WLANs"
    assert tool_title("set_radio_min_rssi") == "Set Radio Min RSSI"
    assert tool_title("create_static_dhcp_lease") == "Create Static DHCP Lease"
    assert tool_title("list_ap_groups") == "List AP Groups"
    assert tool_title("list_clients") == "List Clients"
    assert tool_title("get_mdns_settings") == "Get mDNS Settings"
    assert tool_title("set_device_led") == "Set Device LED"


async def test_every_tool_sets_its_own_title(server: FastMCP) -> None:
    """Set on the tool, not left to FastMCP's ``str.title()`` fallback."""
    tools = await server.list_tools()
    assert len(tools) == 155
    missing = sorted(t.name for t in tools if not t.title)
    assert missing == []
    wrong = sorted(t.name for t in tools if t.title != tool_title(t.name))
    assert wrong == []


async def test_titles_reach_the_client(server: FastMCP) -> None:
    async with Client(server) as client:
        tools = {t.name: t for t in await client.list_tools()}
    assert tools["get_wan_ipv6"].title == "Get WAN IPv6"
    assert all(t.title == tool_title(name) for name, t in tools.items())


# ---------------------------------------------------------------------------
# Enums and bounds
# ---------------------------------------------------------------------------

#: (tool, base arguments, parameter, a valid value, an invalid value).
#: The base arguments only have to get the call past the schema: "accepted"
#: means the tool body ran, whatever it then answered.
CASES: list[tuple[str, dict[str, Any], str, Any, Any]] = [
    ("create_vlan", {"name": "t", "subnet": "10.9.0.0/24", "dry_run": True}, "vlan_id", 4094, 1),
    ("create_vlan", {"name": "t", "subnet": "10.9.0.0/24", "dry_run": True}, "vlan_id", 2, 4095),
    (
        "create_iot_network",
        {"name": "t", "passphrase": "longpassphrase", "dry_run": True},
        "vlan_id",
        42,
        0,
    ),
    (
        "create_guest_network",
        {"name": "g", "ssid": "g", "passphrase": "longpassphrase", "dry_run": True},
        "vlan_id",
        300,
        4095,
    ),
    (
        "create_route",
        {"name": "r", "destination": "10.99.0.0/24", "next_hop": "192.168.1.254", "dry_run": True},
        "distance",
        255,
        256,
    ),
    (
        "set_port_state",
        {"device_mac": SWITCH_MAC, "enable": True, "dry_run": True},
        "port_idx",
        1,
        0,
    ),
    (
        "set_radio_tx_power",
        {"device_mac": AP_MAC, "mode": "auto", "dry_run": True},
        "band",
        " 5G ",
        "7g",
    ),
    (
        "set_radio_tx_power",
        {"device_mac": AP_MAC, "band": "5g", "dry_run": True},
        "mode",
        "LOW",
        "loud",
    ),
    (
        "set_radio_min_rssi",
        {"device_mac": AP_MAC, "band": "5g", "enabled": True, "dry_run": True},
        "rssi_dbm",
        -75,
        -101,
    ),
    (
        "set_radio_min_rssi",
        {"device_mac": AP_MAC, "band": "5g", "enabled": True, "dry_run": True},
        "rssi_dbm",
        -1,
        1,
    ),
    (
        "set_radio_channel",
        {"device_mac": AP_MAC, "channel": "36", "dry_run": True},
        "band",
        "na",
        "5ghz",
    ),
    (
        "set_radio_min_rssi",
        {"device_mac": AP_MAC, "enabled": False, "dry_run": True},
        "band",
        "2G",
        "",
    ),
    (
        "set_radio_channel",
        {"device_mac": AP_MAC, "band": "5g", "channel": "36", "dry_run": True},
        "width_mhz",
        80,
        33,
    ),
    (
        "create_firewall_group",
        {"name": "g", "members": ["10.0.0.0/24"], "dry_run": True},
        "group_type",
        "Port-Group",
        "magic-group",
    ),
    (
        "create_firewall_policy",
        {"name": "p", "source_zone": "Internal", "destination_zone": "External"},
        "action",
        "ALLOW",
        "accept",
    ),
    (
        "create_firewall_policy",
        {"name": "p", "action": "block", "source_zone": "Internal", "destination_zone": "Dmz"},
        "protocol",
        "icmpv6",
        "gre",
    ),
    (
        "create_firewall_policy",
        {"name": "p", "action": "block", "source_zone": "Internal", "destination_zone": "Dmz"},
        "ip_version",
        "ipv4_and_ipv6",
        "IPV5",
    ),
    ("update_firewall_policy", {"policy": "nope"}, "action", "reject", "accept"),
    ("set_wan_ipv6", {"dry_run": True}, "connection_type", "DHCPv6", "ipv6plus"),
    ("set_wan_ipv6", {"dry_run": True}, "prefix_delegation", "prefix-delegation", "maybe"),
    ("set_wan_ipv6", {"dry_run": True}, "dns_preference", "manual", "dns"),
    ("set_lan_ipv6", {"network_id": "x", "dry_run": True}, "interface_type", "pd", "magic"),
    ("set_lan_ipv6", {"network_id": "x", "dry_run": True}, "address_assignment", "slaac", "dhcp"),
    (
        "set_lan_ipv6",
        {"network_id": "x", "interface_type": "pd", "dry_run": True},
        "prefix_id",
        65535,
        65536,
    ),
    ("set_lan_ipv6", {"network_id": "x", "dry_run": True}, "prefix_id", -1, -2),
    ("set_threat_management", {"enabled": True, "dry_run": True}, "mode", "ips", "blocking"),
    ("set_guest_portal", {}, "auth", "hotspot", "telepathy"),
    ("set_guest_portal", {}, "expire_minutes", 480, 0),
    ("get_client_sessions", {"mac": CLIENT_MAC}, "hours", 720, 721),
    ("get_client_sessions", {"mac": CLIENT_MAC}, "limit", 1000, 1001),
    ("list_events", {}, "hours", 1, 0),
    ("list_events", {}, "limit", 1000, 0),
    ("list_alarms", {}, "hours", 720, 721),
    ("list_alarms", {}, "limit", 1, 1001),
    ("list_threat_detections", {}, "hours", 24, 0),
    ("list_threat_detections", {}, "limit", 100, -1),
    ("get_speedtest_results", {}, "limit", 1000, 1001),
    ("list_top_talkers", {}, "limit", 1, 0),
    ("list_motion_events", {}, "limit", 1000, 1001),
    ("list_motion_events", {}, "hours_back", 720, 721),
    ("list_smart_detections", {}, "detection_type", "package", "bigfoot"),
    ("list_smart_detections", {}, "limit", 1, 0),
    ("list_smart_detections", {}, "hours_back", 1, 0),
    ("list_recordings", {"camera_id": "abc"}, "hours_back", 720, 721),
    ("set_camera_recording_mode", {"camera_id": "abc", "dry_run": True}, "mode", "never", "panic"),
    (
        "set_motion_sensitivity",
        {"camera_id": "abc", "dry_run": True},
        "sensitivity",
        100,
        101,
    ),
    ("set_device_led", {"device_mac": AP_MAC, "dry_run": True}, "state", "ON", "blink"),
    ("set_device_led", {"device_mac": AP_MAC, "dry_run": True}, "brightness", 0, 101),
    ("set_etherlighting", {"device_mac": AP_MAC, "dry_run": True}, "mode", "Speed", "vlan"),
    ("set_etherlighting", {"device_mac": AP_MAC, "dry_run": True}, "behavior", "breath", "blink"),
    ("set_etherlighting", {"device_mac": AP_MAC, "dry_run": True}, "led_mode", "standard", "off"),
    ("set_etherlighting", {"device_mac": AP_MAC, "dry_run": True}, "brightness", 1, 0),
    ("set_device_screen", {"device_mac": AP_MAC, "dry_run": True}, "brightness", 1, 0),
    ("set_device_screen", {"device_mac": AP_MAC, "dry_run": True}, "idle_timeout", 10, 9),
    ("set_device_screen", {"device_mac": AP_MAC, "dry_run": True}, "rotation", 270, 45),
    ("set_screen_defaults", {"dry_run": True}, "brightness", 100, 101),
    ("set_screen_defaults", {"dry_run": True}, "idle_timeout", 3600, 3601),
    ("set_chime_ring", {"chime_id": "abc", "dry_run": True}, "volume", 0, 101),
    ("set_chime_ring", {"chime_id": "abc", "dry_run": True}, "repeat_times", 6, 7),
    ("set_motion_sensitivity", {"camera_id": "abc", "dry_run": True}, "sensitivity", 0, -1),
    (
        "provision_camera",
        {"camera_id": "abc", "dry_run": True},
        "recording_mode",
        "always",
        "bogus",
    ),
    ("provision_camera", {"camera_id": "abc", "dry_run": True}, "sensitivity", 50, 150),
    ("provision_camera", {"camera_id": "abc", "dry_run": True}, "retention_days", 0, -3),
    ("audit_expiring_credentials", {}, "days_ahead", 0, -1),
    ("audit_expiring_credentials", {}, "credential_type", "mobile", "biometric"),
    ("list_access_events", {}, "hours_back", 720, 721),
    ("list_access_events", {}, "result", "denied", "maybe"),
    ("list_access_events", {}, "limit", 1000, 1001),
    ("get_recent_access_events", {}, "limit", 1000, 1001),
    ("summarize_access_activity", {}, "hours_back", 720, 0),
    ("list_failed_access_attempts", {}, "hours_back", 1, 0),
    ("list_failed_access_attempts", {}, "limit", 1, 0),
]


def _schema_refusal(result: Any, param: str) -> bool:
    """True when the call was refused by input validation on ``param``."""
    text = _text(result)
    return bool(result.is_error) and "validation error" in text and param in text


@pytest.mark.parametrize(
    ("tool", "base", "param", "valid", "invalid"),
    CASES,
    ids=[f"{c[0]}.{c[2]}={c[4]!r}" for c in CASES],
)
async def test_enum_or_bound_accepts_valid_and_refuses_invalid(
    server: FastMCP, tool: str, base: dict[str, Any], param: str, valid: Any, invalid: Any
) -> None:
    async with Client(server) as client:
        ok = await client.call_tool_mcp(tool, {**base, param: valid})
        bad = await client.call_tool_mcp(tool, {**base, param: invalid})
    assert not _schema_refusal(ok, param), _text(ok)
    assert "validation error" not in _text(ok), _text(ok)
    assert _schema_refusal(bad, param), _text(bad)


async def test_every_case_is_published_in_the_schema(server: FastMCP) -> None:
    """The constraint a client sees in ``tools/list`` is the one enforced."""
    async with Client(server) as client:
        schemas = {t.name: t.input_schema for t in await client.list_tools()}
    for tool, _base, param, _valid, _invalid in CASES:
        prop = schemas[tool]["properties"][param]
        options = prop.get("anyOf", [prop])
        constrained = [o for o in options if "enum" in o or "minimum" in o or "maximum" in o]
        assert constrained, (tool, param, prop)


async def test_every_constrained_parameter_has_a_case(server: FastMCP) -> None:
    """A new enum or bound must come with a valid and an invalid value above."""
    async with Client(server) as client:
        tools = await client.list_tools()
    constrained = set()
    for tool in tools:
        for name, prop in (tool.input_schema or {}).get("properties", {}).items():
            options = prop.get("anyOf", [prop])
            if any("enum" in o or "minimum" in o or "maximum" in o for o in options):
                constrained.add((tool.name, name))
    assert constrained == {(c[0], c[2]) for c in CASES}


def _enum(alias: Any) -> set[Any]:
    """The values a ``Literal`` alias (bare, or inside ``Annotated``) allows."""
    schema = TypeAdapter(alias).json_schema()
    return set(schema["enum"])


def _bounds(alias: Any) -> tuple[Any, Any]:
    schema = TypeAdapter(alias).json_schema()
    return schema.get("minimum"), schema.get("maximum")


def test_each_enum_matches_the_constant_its_tool_body_checks() -> None:
    """A schema enum and a body check that disagree would block a valid call."""
    radio = set(devices._RADIO_BY_BAND) | set(devices._BAND_BY_RADIO)
    assert _enum(params.RadioBand) == radio
    assert _enum(params.TxPowerMode) == set(devices._TX_POWER_MODES)
    assert _enum(params.ChannelWidth) == {0, *devices._CHANNEL_WIDTHS}
    assert _enum(params.FirewallGroupType) == set(firewall._FIREWALL_GROUP_TYPES)
    assert _enum(params.PolicyAction) == {a.lower() for a in zp.ACTIONS}
    assert _enum(params.PolicyActionOrKeep) == {"", *(a.lower() for a in zp.ACTIONS)}
    assert _enum(params.PolicyProtocol) == set(zp.PROTOCOLS)
    assert _enum(params.PolicyIpVersion) == set(zp.IP_VERSIONS)
    assert _enum(params.WanV6ConnectionType) == {"", *ipv6._WAN_V6_TYPES}
    assert _enum(params.WanV6PrefixDelegation) == {"", *ipv6._WAN_DELEGATION_ALIASES}
    assert _enum(params.V6DnsPreference) == {"", *ipv6._PREFERENCE}
    assert _enum(params.LanV6InterfaceType) == {"", *ipv6._LAN_V6_INTERFACE_TYPES}
    assert _enum(params.LanV6AddressAssignment) == {"", *ipv6._LAN_V6_ASSIGNMENT}
    assert _enum(params.LedState) == set(lighting.LED_STATES)
    assert _enum(params.EtherlightingMode) == set(lighting.ETHERLIGHTING_MODES)
    assert _enum(params.EtherlightingBehavior) == set(lighting.ETHERLIGHTING_BEHAVIORS)
    assert _enum(params.EtherlightingLedMode) == set(lighting.ETHERLIGHTING_LED_MODES)
    assert _enum(params.ThreatMode) == {"", *threat_management._ALLOWED_MODES}
    assert _enum(params.GuestPortalAuth) == set(guest_portal.ALLOWED_AUTH)
    assert _enum(params.RecordingMode) == set(protect_mod.RECORDING_MODES)
    assert _enum(params.SmartDetectType) == set(protect_mod.SMART_DETECT_TYPES)
    assert _enum(params.CredentialTypeFilter) == {"", *access_mod.CREDENTIAL_TYPES}
    assert _enum(params.AccessResultFilter) == {"", *access_mod.EVENT_RESULTS}


def test_each_bound_matches_the_limit_its_tool_body_checks() -> None:
    assert _bounds(params.LookbackHours) == (1, observability.MAX_LOG_HOURS)
    assert _bounds(params.LookbackHours) == (1, protect_mod.MAX_HOURS_BACK)
    assert _bounds(params.LookbackHours) == (1, access_mod.MAX_HOURS_BACK)
    assert _bounds(params.ResultLimit) == (1, protect_mod.MAX_LIMIT)
    assert _bounds(params.ResultLimit) == (1, access_mod.MAX_LIMIT)
    assert _bounds(params.PrefixId) == (-1, ipv6._PREFIX_ID_MAX)
    assert _bounds(params.VlanId) == (2, 4094)
    assert _bounds(params.RouteDistance) == (1, 255)
    assert _bounds(params.MinRssiDbm) == (-100, 0)
    assert _bounds(params.MotionSensitivity) == (0, 100)
    assert _bounds(params.LedBrightness) == (0, 100)
    assert _bounds(params.EtherlightingBrightness) == (1, 100)
    assert _bounds(params.ChimeVolume) == (0, 100)
    assert _bounds(params.ChimeRepeats) == (1, 6)


# ---------------------------------------------------------------------------
# The unknown-controller message
# ---------------------------------------------------------------------------


def test_unknown_controller_error_str_is_the_message() -> None:
    exc = UnknownControllerError("Unknown controller 'nope'. Available: default.")
    assert str(exc) == "Unknown controller 'nope'. Available: default."
    assert isinstance(exc, KeyError)  # every ``except KeyError`` still catches it


async def test_unknown_controller_message_has_no_extra_quotes(server: FastMCP) -> None:
    async with Client(server) as client:
        result = await client.call_tool_mcp("list_devices", {"controller": "nope"})
    assert json.loads(_text(result))["error"] == "Unknown controller 'nope'. Available: default."


async def test_console_tools_report_an_unknown_controller_without_quotes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The console tools resolve the controller themselves, outside stub mode.

    An unknown name is refused by the registry first. The console module's own
    raise covers a name the registry knows but the settings no longer list,
    reached here by emptying the settings' controller list after the server is
    built.
    """
    for var in ("STUB_MODE", "MCP_TRANSPORT", "MCP_UNIFI_CONTROLLERS_FILE", "UNIFI_HOST"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network")
    settings = Settings(
        stub_mode=False,
        unifi_host="gateway.test",
        unifi_api_key="test-key",
        log_format="text",
        auth_required=False,
    )
    server = build_server(settings)
    tools = ("get_console_health", "get_console_info", "get_console_firmware")
    async with Client(server) as client:
        for tool in tools:
            result = await client.call_tool_mcp(tool, {"controller": "nope"})
            assert result.is_error is True, tool
            assert json.loads(_text(result))["error"] == (
                "Unknown controller 'nope'. Available: default."
            ), tool
        settings.controllers.clear()
        for tool in tools:
            result = await client.call_tool_mcp(tool, {"controller": "default"})
            assert result.is_error is True, tool
            assert json.loads(_text(result))["error"] == (
                "Unknown controller 'default'. Available: (none)."
            ), tool


async def test_channel_width_accepts_a_numeric_string_as_before(
    server: FastMCP,
) -> None:
    """``width_mhz="80"`` worked when the parameter was a plain ``int``; it still does."""
    async with Client(server) as client:
        for width in (80, "80", " 40 "):
            result = await client.call_tool_mcp(
                "set_radio_channel",
                {"device_mac": AP_MAC, "band": "5g", "width_mhz": width, "dry_run": True},
            )
            assert not result.is_error, (width, _text(result))
            after = json.loads(_text(result))["would_apply"]["after"]
            assert str(after["ht"]) == str(width).strip()
        refused = await client.call_tool_mcp(
            "set_radio_channel",
            {"device_mac": AP_MAC, "band": "5g", "width_mhz": "33", "dry_run": True},
        )
    assert _schema_refusal(refused, "width_mhz")


# ---------------------------------------------------------------------------
# The tools' own checks: the second layer behind the schema
# ---------------------------------------------------------------------------

#: Invalid values the schema now refuses that no tool body ever refused:
#: they were ignored before (see the PR's behaviour changes).
_NO_BODY_CHECK = {("set_lan_ipv6", "prefix_id", -2)}


@pytest.mark.parametrize(
    ("tool", "base", "param", "invalid"),
    [(c[0], c[1], c[2], c[4]) for c in CASES if (c[0], c[2], c[4]) not in _NO_BODY_CHECK],
    ids=[f"{c[0]}.{c[2]}={c[4]!r}" for c in CASES if (c[0], c[2], c[4]) not in _NO_BODY_CHECK],
)
async def test_tool_body_still_refuses_what_the_schema_refuses(
    server: FastMCP, states: Any, tool: str, base: dict[str, Any], param: str, invalid: Any
) -> None:
    """Called directly, past the schema, each tool still refuses the value itself.

    The schema makes these checks unreachable through MCP, so without this a
    body check could be deleted with every other test still green. A direct
    call (another tool, a test, a future caller) still depends on them.
    """
    if "firewall_policy" in tool:
        states[0].zone_firewall.migrate()
    if tool == "update_firewall_policy":
        create = (await server.get_tool("create_firewall_policy")).fn
        made = json.loads(
            await create(name="p", action="block", source_zone="Internal", destination_zone="Dmz")
        )
        assert "error" not in made, made
        base = {**base, "policy": "p"}
    fn = (await server.get_tool(tool)).fn
    out = json.loads(await fn(**{**base, param: invalid}))
    assert isinstance(out, dict) and isinstance(out.get("error"), str), out
    named = "port" if param == "port_idx" else param
    assert named in out["error"], out["error"]


# ---------------------------------------------------------------------------
# Schema refusals are audited (denied_by="schema")
# ---------------------------------------------------------------------------


@pytest.fixture
def audit_path(tmp_path: Any) -> Any:
    path = tmp_path / "audit.jsonl"
    set_audit_log(AuditLog(sink=FileSink(path)))
    yield path
    set_audit_log(None)


def _records(path: Any) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


#: The five calls that wrote an audit line on main and none on the first
#: version of this PR (review round 1), plus a wrong-type argument, which was
#: never audited before either.
SCHEMA_REFUSALS: list[tuple[str, dict[str, Any], str, str]] = [
    ("create_vlan", {"name": "x", "vlan_id": 1, "subnet": "10.1.1.0/24"}, "vlan_id", "1"),
    ("list_events", {"hours": 721}, "hours", "721"),
    ("set_threat_management", {"enabled": False, "mode": "bogus"}, "mode", "bogus"),
    (
        "set_radio_min_rssi",
        {"device_mac": AP_MAC, "band": "5g", "enabled": False, "rssi_dbm": 5},
        "rssi_dbm",
        "5",
    ),
    ("set_lan_ipv6", {"network_id": "x", "prefix_id": -2}, "prefix_id", "-2"),
    ("list_events", {"hours": "lots"}, "hours", "lots"),
]


@pytest.mark.parametrize(
    ("tool", "args", "param", "value"),
    SCHEMA_REFUSALS,
    ids=[f"{t}.{p}" for t, _, p, _ in SCHEMA_REFUSALS],
)
async def test_a_schema_refusal_writes_one_record_without_the_value(
    server: FastMCP, audit_path: Any, tool: str, args: dict[str, Any], param: str, value: str
) -> None:
    async with Client(server) as client:
        result = await client.call_tool_mcp(tool, args)
    assert _schema_refusal(result, param)
    records = _records(audit_path)
    assert len(records) == 1, records
    record = records[0]
    assert record["tool"] == tool
    assert record["denied_by"] == DENIED_BY_SCHEMA
    assert record["success"] is False
    assert record["result"] is None
    assert record["error"].startswith(f"Refused by input validation ({param}: ")
    assert value not in record["error"]
    assert "input_value" not in record["error"]


async def test_a_too_long_secret_never_reaches_the_log(server: FastMCP, audit_path: Any) -> None:
    secret = "S3CRET-" * 40  # 280 characters, past the 128-character cap
    async with Client(server) as client:
        result = await client.call_tool_mcp(
            "create_wlan", {"name": "w", "passphrase": secret, "network_id": "x"}
        )
    assert _schema_refusal(result, "passphrase")
    text = audit_path.read_text()
    assert "S3CRET" not in text
    (record,) = _records(audit_path)
    assert record["denied_by"] == DENIED_BY_SCHEMA
    assert "passphrase: string_too_long" in record["error"]


async def test_a_too_long_value_is_capped_in_the_record(server: FastMCP, audit_path: Any) -> None:
    """The record holds what was attempted, bounded: it is not where a 1 MB name is kept."""
    async with Client(server) as client:
        await client.call_tool_mcp("rename_device", {"mac": AP_MAC, "name": "N" * 1_000_000})
    (record,) = _records(audit_path)
    assert record["denied_by"] == DENIED_BY_SCHEMA
    assert len(audit_path.read_text()) < 10_000
    assert record["args"]["name"].endswith("[truncated from 1000000 characters]")


async def test_schema_refusals_chain_and_verify(server: FastMCP, audit_path: Any) -> None:
    async with Client(server) as client:
        await client.call_tool_mcp("list_events", {"hours": 24})
        for tool, args, _param, _value in SCHEMA_REFUSALS:
            await client.call_tool_mcp(tool, args)
        await client.call_tool_mcp("list_networks", {})
    records = _records(audit_path)
    assert [r["denied_by"] for r in records] == [None, *["schema"] * 6, None]
    assert audit_verify.main([str(audit_path)]) == 0


async def test_replay_skips_a_schema_refusal(server: FastMCP, audit_path: Any) -> None:
    async with Client(server) as client:
        await client.call_tool_mcp("list_events", {"hours": 721})
    events = parse_jsonl(audit_path.read_text().splitlines())
    settings = Settings(stub_mode=True, log_format="text", mcp_transport="stdio")
    results = await replay_events(
        events,
        stub_mode=True,
        target_controller=None,
        i_mean_it=False,
        server=build_server(settings, stub=make_stub_state()),
    )
    assert [(r.skipped, r.skip_reason) for r in results] == [
        (True, "refused at capture time by schema; never dispatched")
    ]


async def test_a_gate_refusal_is_recorded_once_by_the_gate_not_the_schema(
    monkeypatch: pytest.MonkeyPatch, states: Any, audit_path: Any
) -> None:
    """Read-only refuses first; the schema never sees the call, so one record."""
    network, protect, access = states
    server = build_server(
        _settings(monkeypatch, readonly=True),
        stub=network,
        protect_stub=protect,
        access_stub=access,
    )
    async with Client(server) as client:
        await client.call_tool_mcp(
            "create_vlan", {"name": "x", "vlan_id": 1, "subnet": "10.1.1.0/24"}
        )
    assert [r["denied_by"] for r in _records(audit_path)] == ["readonly"]


async def test_other_failures_are_not_recorded_as_schema_refusals(
    server: FastMCP, audit_path: Any
) -> None:
    async with Client(server) as client:
        unknown = await client.call_tool_mcp("no_such_tool", {})
        ok = await client.call_tool_mcp("list_events", {"hours": 24})
    assert unknown.is_error and not ok.is_error
    assert [r["denied_by"] for r in _records(audit_path)] == [None]


async def test_a_long_caller_chosen_key_gives_a_bounded_error(
    server: FastMCP, audit_path: Any
) -> None:
    """Locations name caller-chosen keys: an unknown argument, an extra item key."""
    long_key = "K" * 300_000
    async with Client(server) as client:
        await client.call_tool_mcp("list_events", {"hours": 721, long_key: 1})
        await client.call_tool_mcp(
            "update_clients", {"updates": [{"mac": CLIENT_MAC, "name": "x", long_key: 1}]}
        )
    records = _records(audit_path)
    assert [r["denied_by"] for r in records] == ["schema", "schema"]
    for line in audit_path.read_text().splitlines():
        assert len(line) < 20_000, len(line)
    for record in records:
        assert len(record["error"]) < 1_000, len(record["error"])
        assert "K" * (MAX_LOC_PART_CHARS + 1) not in record["error"]
    assert "hours: less_than_equal" in records[0]["error"]


async def test_a_hostile_key_is_cleaned_in_the_error(server: FastMCP, audit_path: Any) -> None:
    async with Client(server) as client:
        await client.call_tool_mcp("list_events", {"hours": 721, "evil‮key​": 1})
    (record,) = _records(audit_path)
    assert record["denied_by"] == DENIED_BY_SCHEMA
    assert "‮" not in record["error"] and "​" not in record["error"]
    assert "evil�key�" in record["error"]


def _context(tool: str) -> MiddlewareContext[Any]:
    return MiddlewareContext(message=mt.CallToolRequestParams(name=tool, arguments={"hours": 1}))


@pytest.mark.parametrize(
    "exc",
    [
        FastMCPValidationError("output did not validate"),
        FastMCPValidationError("another model"),
    ],
    ids=["no-cause", "other-model-cause"],
)
async def test_only_argument_validation_is_recorded(audit_path: Any, exc: Exception) -> None:
    """A FastMCP ValidationError that is not Pydantic's ``call[<tool>]`` error passes through."""
    if "another" in str(exc):
        try:
            TypeAdapter(params.ResultLimit).validate_python(0)
        except pydantic.ValidationError as cause:
            exc.__cause__ = cause  # title is "constrained-int", not "call[list_events]"

    async def call_next(_context: Any) -> Any:
        raise exc

    with pytest.raises(FastMCPValidationError):
        await SchemaRefusalAuditMiddleware().on_call_tool(_context("list_events"), call_next)
    assert _records(audit_path) == []
