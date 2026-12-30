"""The stub and the real client must answer the same tool call the same way.

Most tool tests and every agent evaluation run on ``StubBackend``. If the stub
answers in a shape the real client does not, they pass on behaviour no console
has. Each case here makes one tool call twice from the same records: once on
the stub, once through ``RealBackend`` and ``UniFiClient`` to an HTTP console
model (``tests/fake_console.py``). The answers must match, and so must the
records left behind, which is what proves the request body arrived whole.

Where the two differ today, the difference is written down in a test of its
own. If one side changes, that test fails and the entry goes.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator
from typing import Any

import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients.stubs import StubState
from mcp_unifi.clients.unifi import UniFiClient
from mcp_unifi.config import Settings
from mcp_unifi.redaction import redact
from mcp_unifi.server import build_server
from tests.fake_console import REST_COLLECTIONS, V2_COLLECTIONS, FakeConsole
from tests.network.conftest import _call

PASSPHRASE = "correct-horse-battery"
UNKNOWN_ID = "00000000-0000-4000-8000-000000000000"
UNKNOWN_MAC = "00:00:5e:00:53:99"
SWITCH = "f4:e2:c6:00:00:03"
NEW_MAC = "00:00:5e:00:53:10"
AP, SWITCH = "f4:e2:c6:00:00:02", "f4:e2:c6:00:00:03"
NAS, ECHO = "aa:bb:cc:00:00:03", "aa:bb:cc:00:00:04"

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
#: ``stub_mode`` says which side answered, ``ts`` is the clock, and a console
#: assigns ``site_id`` and ``legacy_id`` where the model does not.
_IGNORED = {"stub_mode", "ts", "site_id", "legacy_id"}


class Pair:
    """One stub server and one real-client server over the same seed records."""

    def __init__(self) -> None:
        self.state = StubState()
        common: dict[str, Any] = {"auth_required": False, "approval": "token", "_env_file": None}
        self.client = UniFiClient(host="gateway.test", api_key="test-api-key-1234")
        self.stub = build_server(Settings(stub_mode=True, **common), stub=self.state)
        self.real = build_server(
            Settings(
                stub_mode=False,
                unifi_host="gateway.test",
                unifi_api_key="test-api-key-1234",
                unifi_write_api="private",
                **common,
            ),
            unifi=self.client,
        )
        self.reset()

    def reset(self) -> None:
        """Same servers, fresh records: a server build is the slow part of a tool test."""
        vars(self.state).clear()
        vars(self.state).update(vars(StubState()))
        # The stub seeds no Dynamic DNS record, so there would be none to update.
        self.state.create_dynamic_dns({"service": "dyndns", "host_name": "a.example.com"})
        self.console = FakeConsole(self.state)
        self.seed_ids = set(_UUID.findall(json.dumps(self._records(), default=str)))

    def _records(self) -> list[Any]:
        return [v for v in vars(self.state).values() if isinstance(v, list | dict)]

    def comparable(self, value: Any) -> Any:
        """``value`` with new ids masked, secrets redacted and the ignored keys gone."""
        text = _UUID.sub(
            lambda m: m.group() if m.group() in self.seed_ids | {UNKNOWN_ID} else "<new id>",
            json.dumps(redact(value), sort_keys=True, default=str),
        )

        def strip(node: Any) -> Any:
            if isinstance(node, dict):
                return {k: strip(v) for k, v in node.items() if k not in _IGNORED}
            return [strip(v) for v in node] if isinstance(node, list) else node

        return strip(json.loads(text))

    def stored(self) -> tuple[dict[str, Any], dict[str, Any]]:
        """What each side holds now: ``(stub, console)``."""
        names = {*REST_COLLECTIONS.values(), *V2_COLLECTIONS.values()}
        stub = {n: getattr(self.state, n) for n in names}
        console: dict[str, Any] = dict(self.console.store)
        stub["reservations"] = [r for r in self.state.dhcp_leases if r.get("use_fixedip")]
        console["reservations"] = [r for r in self.console.users if r.get("use_fixedip")]
        stub["aliases"] = {u["mac"]: u.get("name") for u in self.state.list_user_records()}
        console["aliases"] = {u["mac"]: u.get("name") for u in self.console.users}
        stub["settings"], console["settings"] = self.state.settings, self.console.settings
        stub["blocked"] = [c["mac"] for c in self.state.clients if c.get("blocked")]
        console["blocked"] = [c["mac"] for c in self.console.clients if c.get("blocked")]
        return self.comparable(stub), self.comparable(console)


@pytest.fixture(scope="module")
def _pair() -> Pair:
    return Pair()


@pytest.fixture
def pair(_pair: Pair) -> Iterator[Pair]:
    _pair.reset()
    with respx.mock(assert_all_called=False) as router:
        router.route().mock(side_effect=lambda request: _pair.console(request))
        yield _pair


async def _run(server: FastMCP, tool: str, args: dict[str, Any]) -> Any:
    """Call a tool, and confirm it when it answers with a preview."""
    result = await _call(server, tool, copy.deepcopy(args))
    if isinstance(result, dict) and result.get("preview") is True:
        result = await _call(server, "confirm_destructive_action", {"token": result["token"]})
    return result


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------

READS: list[tuple[str, dict[str, Any]]] = [
    *(
        (tool, {})
        for tool in (
            "list_networks",
            "list_wlans",
            "list_ap_groups",
            "list_firewall_rules",
            "list_firewall_policies",
            "list_firewall_zones",
            "list_firewall_groups",
            "list_routes",
            "list_traffic_rules",
            "list_traffic_routes",
            "list_content_filters",
            "list_dynamic_dns",
            "list_port_profiles",
            "list_devices",
            "list_clients",
            "list_dhcp_leases",
            "list_port_forwards",
            "list_honeypots",
            "get_site_health",
            "get_wan_status",
            "get_wan_ipv6",
            "get_speedtest_results",
            "get_system_info",
            "get_gateway_stats",
            "get_anomalies",
            "get_threat_management",
            "get_teleport_config",
            "get_guest_portal",
            "get_mdns_settings",
            "get_etherlighting_colors",
            "audit_open_ports",
            "backup_config",
        )
    ),
    ("list_devices", {"compact": False}),
    ("list_top_talkers", {"limit": 2}),
    ("get_device_stats", {"mac": AP}),
    ("get_device_stats", {"mac": UNKNOWN_MAC}),
    ("get_device_radios", {"device_mac": AP}),
    ("get_client_stats", {"mac": NAS}),
    ("get_client_stats", {"mac": UNKNOWN_MAC}),
    ("get_client_sessions", {"hours": 48}),
    ("get_client_sessions", {"hours": 48, "limit": 1}),
    ("get_client_sessions", {"hours": 2}),
    ("get_client_sessions", {"hours": 48, "mac": "aa:bb:cc:00:00:02"}),
    ("get_network_details", {"name": "Default"}),
    ("get_network_details", {"name": "No such network"}),
]


@pytest.mark.parametrize(("tool", "args"), READS, ids=lambda v: v if isinstance(v, str) else "")
async def test_a_read_answers_the_same_on_both(pair: Pair, tool: str, args: dict[str, Any]) -> None:
    stub = await _run(pair.stub, tool, args)
    real = await _run(pair.real, tool, args)

    assert pair.console.requests, "the real side answered without asking the console"
    assert {m for m, _, _ in pair.console.requests} <= {"GET", "POST"}
    assert pair.comparable(real) == pair.comparable(stub)


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------

#: ``(tool, collection the id comes from, id argument, other arguments)``.
#: The id is the last record of the collection, looked up at run time.
WRITES: list[tuple[str, str, str, dict[str, Any]]] = [
    ("create_vlan", "", "", {"name": "Lab", "vlan_id": 70, "subnet": "10.70.0.1/24"}),
    ("update_vlan", "networks", "network_id", {"updates": {"name": "Main"}}),
    ("create_wlan", "networks", "network_id", {"name": "Lab", "passphrase": PASSPHRASE}),
    ("update_wlan", "wlans", "wlan_id", {"updates": {"name": "Casa"}}),
    ("create_firewall_rule", "", "", {"name": "r", "ruleset": "LAN_IN", "action": "drop"}),
    ("update_firewall_rule", "firewall_rules", "rule_id", {"updates": {"enabled": False}}),
    ("create_firewall_group", "", "", {"name": "g", "group_type": "port-group", "members": ["22"]}),
    ("update_firewall_group", "firewall_groups", "group_id", {"members": ["8443"]}),
    ("create_route", "", "", {"name": "r", "destination": "10.98.0.0/24", "next_hop": "10.0.0.2"}),
    ("update_route", "routes", "route_id", {"updates": {"enabled": False}}),
    (
        "create_traffic_rule",
        "",
        "",
        {"rule": {"action": "BLOCK", "matching_target": "INTERNET", "enabled": True}},
    ),
    ("update_traffic_rule", "traffic_rules", "rule_id", {"updates": {"description": "x"}}),
    ("toggle_traffic_rule", "traffic_rules", "rule_id", {"enabled": False}),
    ("toggle_traffic_route", "traffic_routes", "route_id", {"enabled": False}),
    ("update_content_filter", "content_filters", "filter_id", {"updates": {"enabled": False}}),
    (
        "create_dynamic_dns",
        "",
        "",
        {"service": "dyndns", "host_name": "h.example.com", "login": "u", "password": PASSPHRASE},
    ),
    ("update_dynamic_dns", "dynamic_dns", "ddns_id", {"updates": {"host_name": "b.example.com"}}),
    ("create_port_profile", "", "", {"name": "cams"}),
    ("update_port_profile", "port_profiles", "profile_id", {"updates": {"poe_mode": "auto"}}),
    ("rename_device", "", "", {"device_mac": AP, "name": "Attic"}),
    ("set_device_led", "", "", {"device_mac": AP, "state": "off", "color": "#00ff00"}),
    ("set_etherlighting", "", "", {"device_mac": SWITCH, "mode": "network", "brightness": 40}),
    ("set_etherlighting_colors", "", "", {"speed": {"10GbE": "#ff0000", "GbE": "default"}}),
    ("set_device_screen", "", "", {"device_mac": SWITCH, "brightness": 40, "rotation": 180}),
    ("set_screen_defaults", "", "", {"brightness": 40, "touch": False}),
    ("set_radio_channel", "", "", {"device_mac": AP, "band": "na", "channel": "44"}),
    ("restart_device", "", "", {"mac": AP}),
    ("locate_device", "", "", {"mac": AP}),
    ("block_client", "", "", {"mac": ECHO}),
    ("reconnect_client", "", "", {"mac": ECHO}),
    ("update_clients", "", "", {"updates": [{"mac": ECHO, "name": "Echo"}]}),
    ("create_static_dhcp_lease", "networks", "network_id", {"mac": NEW_MAC, "ip": "192.168.1.60"}),
    ("update_static_dhcp_lease", "", "", {"mac": NAS, "fixed_ip": "192.168.1.11"}),
    (
        "create_port_forward",
        "",
        "",
        {"name": "pf", "fwd": "192.168.1.10", "fwd_port": "22", "dst_port": "2222"},
    ),
    ("update_port_forward", "port_forwards", "forward_id", {"updates": {"enabled": False}}),
    ("set_threat_management", "", "", {"enabled": True}),
    ("set_teleport_enabled", "", "", {"enabled": True}),
    ("create_honeypot", "networks", "network_id", {"ip": "192.168.1.250"}),
    ("create_iot_network", "", "", {"name": "IoT", "vlan_id": 71, "passphrase": PASSPHRASE}),
    (
        "create_guest_network",
        "",
        "",
        {"name": "Guest", "ssid": "Guest", "vlan_id": 72, "passphrase": PASSPHRASE},
    ),
    (
        "provision_homelab_service",
        "networks",
        "network_id",
        {"name": "svc", "mac": NEW_MAC, "ip": "192.168.1.61", "ports": [80]},
    ),
    ("quarantine_client", "", "", {"mac": ECHO}),
    ("delete_wlan", "wlans", "wlan_id", {}),
    ("delete_firewall_rule", "firewall_rules", "rule_id", {}),
    ("delete_firewall_group", "firewall_groups", "group_id", {}),
    ("delete_route", "routes", "route_id", {}),
    ("delete_content_filter", "content_filters", "filter_id", {}),
    ("delete_dynamic_dns", "dynamic_dns", "ddns_id", {}),
    ("delete_port_profile", "port_profiles", "profile_id", {}),
    ("delete_port_forward", "port_forwards", "forward_id", {}),
    ("delete_static_dhcp_lease", "dhcp_leases", "lease_id", {}),
]


def _args(pair: Pair, collection: str, id_arg: str, rest: dict[str, Any]) -> dict[str, Any]:
    if not collection:
        return rest
    rows = getattr(pair.state, collection)
    # networks[-1] is the WAN; every case here means a LAN.
    return {id_arg: rows[0 if collection == "networks" else -1]["_id"], **rest}


@pytest.mark.parametrize(
    ("tool", "collection", "id_arg", "rest"), WRITES, ids=[w[0] for w in WRITES]
)
async def test_a_write_answers_and_lands_the_same_on_both(
    pair: Pair, tool: str, collection: str, id_arg: str, rest: dict[str, Any]
) -> None:
    before = pair.stored()[1]
    args = _args(pair, collection, id_arg, rest)

    stub = await _run(pair.stub, tool, args)
    real = await _run(pair.real, tool, args)

    assert not (isinstance(stub, dict) and "error" in stub), stub
    assert pair.comparable(real) == pair.comparable(stub)
    stub_records, console_records = pair.stored()
    if tool == "reconnect_client":
        assert pair.console.requests[-1][2] == {"cmd": "kick-sta", "mac": ECHO}
    else:
        assert console_records != before, "the write changed nothing on the console"
    assert console_records == stub_records


async def test_a_new_passphrase_reaches_the_console(pair: Pair) -> None:
    """The comparison above redacts secrets, so check once that one arrives."""
    await _run(
        pair.real,
        "create_wlan",
        {"name": "Lab", "passphrase": PASSPHRASE, "network_id": pair.state.networks[0]["_id"]},
    )
    assert pair.console.store["wlans"][-1]["x_passphrase"] == PASSPHRASE


# ---------------------------------------------------------------------------
# Records the console does not have
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("update_vlan", {"network_id": UNKNOWN_ID, "updates": {"name": "x"}}),
        ("update_wlan", {"wlan_id": UNKNOWN_ID, "updates": {"name": "x"}}),
        ("update_firewall_rule", {"rule_id": UNKNOWN_ID, "updates": {"enabled": False}}),
        ("update_port_forward", {"forward_id": UNKNOWN_ID, "updates": {"enabled": False}}),
        ("update_port_profile", {"profile_id": UNKNOWN_ID, "updates": {"name": "x"}}),
        ("update_route", {"route_id": UNKNOWN_ID, "updates": {"enabled": False}}),
        ("delete_wlan", {"wlan_id": UNKNOWN_ID}),
        ("delete_firewall_rule", {"rule_id": UNKNOWN_ID}),
        ("delete_port_forward", {"forward_id": UNKNOWN_ID}),
        ("delete_static_dhcp_lease", {"lease_id": UNKNOWN_ID}),
        ("restart_device", {"mac": UNKNOWN_MAC}),
        ("locate_device", {"mac": UNKNOWN_MAC}),
        ("set_port_state", {"device_mac": UNKNOWN_MAC, "port_idx": 5, "enable": False}),
        ("set_port_state", {"device_mac": SWITCH, "port_idx": 99, "enable": False}),
        ("create_static_dhcp_lease", {"mac": NAS, "ip": "192.168.1.60", "network_id": "Default"}),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
async def test_an_unknown_target_is_an_error_on_both_and_changes_nothing(
    pair: Pair, tool: str, args: dict[str, Any]
) -> None:
    """The wording differs (the real side quotes the console), the outcome may not."""
    before = pair.stored()

    stub = await _run(pair.stub, tool, args)
    real = await _run(pair.real, tool, args)

    assert "error" in stub and "error" in real, (stub, real)
    assert pair.stored() == before


# ---------------------------------------------------------------------------
# Known differences. Each one is a place where a stub test proves nothing
# about a console.
# ---------------------------------------------------------------------------


async def test_known_difference_set_port_state_answers_a_port_or_a_device(pair: Pair) -> None:
    """The stub edits ``port_table`` and returns the port. The real side writes
    ``port_overrides`` and returns the whole device record."""
    args = {"device_mac": SWITCH, "port_idx": 5, "enable": False}

    stub = await _run(pair.stub, "set_port_state", args)
    real = await _run(pair.real, "set_port_state", args)

    assert stub == {"port_idx": 5, "enable": False, "poe_mode": "auto", "portconf_id": ""}
    assert real["mac"] == SWITCH
    assert real["port_overrides"] == [{"port_idx": 5, "enable": False}]


@pytest.mark.parametrize("tool", ["block_client", "reconnect_client"])
async def test_known_difference_an_unknown_client_is_an_error_only_on_the_stub(
    pair: Pair, tool: str
) -> None:
    """The real side sends the command and reports success if the console answers 200."""
    assert "error" in await _run(pair.stub, tool, {"mac": UNKNOWN_MAC})
    assert "error" not in await _run(pair.real, tool, {"mac": UNKNOWN_MAC})


async def test_known_difference_trigger_speedtest_started_flag(pair: Pair) -> None:
    """``started`` is the stub's own. The real side passes on what the console sends."""
    assert await _run(pair.stub, "trigger_speedtest", {}) == {"started": True}
    assert "started" not in await _run(pair.real, "trigger_speedtest", {})
