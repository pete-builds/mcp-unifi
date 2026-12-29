"""The capture command, its sanitiser, and every recording in the repository.

The sanitiser decides what a stranger's console data looks like in a public
repository, so its tests plant secrets where a rule based on field names would
miss them. The rule under test is the default: text goes unless something
keeps it.
"""

from __future__ import annotations

import importlib.util
import json
import re
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients.unifi import UniFiClient
from mcp_unifi.config import Settings
from mcp_unifi.server import build_server
from tests import console_fixtures
from tests.network.conftest import _call

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "probe_integration_api.py"
_spec = importlib.util.spec_from_file_location("_console_capture", SCRIPT)
assert _spec is not None and _spec.loader is not None
probe_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe_mod)

WORDS = probe_mod.known_words()
_CLIENT = httpx.Client
KEY = "real-key-0123456789abcdef"
SITE_UUID = "88f7af54-98f8-306a-a1c7-c9349722b1f6"


def _clean(body: Any) -> Any:
    out = probe_mod.Sanitiser(WORDS).body(body)
    probe_mod.check_clean(out, WORDS)
    return out


# ---------------------------------------------------------------------------
# Sanitiser
# ---------------------------------------------------------------------------

#: A value nobody may see, and where a console could put it.
PLANTED: dict[str, Any] = {
    "a passphrase under a harmless name": {"type": "hunter2-hunter2"},
    "a passphrase under an unknown name": {"zzCustomThing": "hunter2-hunter2"},
    "a passphrase as a field name": {"hunter2-hunter2": True},
    "a passphrase deep in an unknown field": {"zzBlob": [{"zzInner": {"k": ["hunter2-hunter2"]}}]},
    "a passphrase in a list of strings": {"group_members": ["hunter2-hunter2"]},
    "a passphrase inside JSON in a string": {"value": '{"psk": "hunter2-hunter2"}'},
    "a passphrase in a URL": {"server": "https://u:hunter2-hunter2@ddns.example.net/x"},
    "a passphrase in an error message": {"meta": {"rc": "error", "msg": "bad hunter2-hunter2"}},
    "a passphrase in a version field": {"version": "hunter2-hunter2"},
    "a passphrase in a port field": {"dst_port": "hunter2-hunter2"},
    "a structured secret": {"x_wgkey": {"material": "hunter2-hunter2", "n": [1, 2]}},
    "an unlisted x_ secret": {"x_something_new": "hunter2-hunter2"},
}


@pytest.mark.parametrize("body", PLANTED.values(), ids=PLANTED.keys())
def test_a_planted_secret_never_comes_out(body: Any) -> None:
    assert "hunter2" not in json.dumps(_clean({"data": [body]}))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("mac", "78:45:58:AB:CD:EF"),
        ("mac", "784558abcdef"),
        ("serial", "784558ABCDEF"),
        ("wan_ip", "81.2.69.142"),
        ("version", "81.2.69.142"),
        ("ip", "2a00:23c7:abcd::17"),
        ("ip_subnet", "81.2.69.0/24"),
        ("hostname", "petes-laptop"),
        ("name", "Home"),
        ("network", "Default"),
        ("essid", "Guest"),
        ("isp_name", "Empire Internet Access"),
        ("email", "someone@example.org"),
        ("timezone", "America/New_York"),
        ("_id", "1f0c9c3e-8a7b-4c1d-9e2f-3a4b5c6d7e8f"),
        ("_id", "65f1a2b3c4d5e6f708192a3b"),
        ("type", "someone@example.org"),
        ("note", "4711"),
    ],
)
def test_identifying_text_is_replaced_in_any_field(field: str, value: str) -> None:
    assert value.lower() not in json.dumps(_clean({field: value})).lower()


def test_numbers_that_identify_are_replaced() -> None:
    out = _clean({"latitude": 42.4439, "lng": -76, "last_seen": 1798528070, "pin_code": 1234})
    numbers = set(re.findall(r"-?\d+(?:\.\d+)?", json.dumps(list(out.values()))))
    assert numbers == {"1.5", "1", "1000000"}


def test_the_same_value_keeps_the_same_replacement() -> None:
    """Without this a client no longer points at its access point."""
    ap, net = "f4:e2:c6:00:00:02", "88a83e2a-5611-4d56-9a4e-4dc5d6cd2f43"
    device, client, first, second = _clean(
        [
            {"mac": ap},
            {"ap_mac": ap.upper().replace(":", "-"), "network_id": net},
            {"_id": net},
            {"_id": "00000000-1111-4222-8333-444444444444"},
        ]
    )
    assert device["mac"] == client["ap_mac"]
    assert client["network_id"] == first["_id"]
    assert first["_id"] != second["_id"]
    # An id stays an id of the same kind: Network 11 sends UUIDs, older ones 24 hex digits.
    assert len(first["_id"]) == len(net) and first["_id"].count("-") == 4


def test_a_dhcp_range_stays_inside_its_subnet() -> None:
    out = _clean(
        {"ip_subnet": "192.168.7.1/24", "dhcpd_start": "192.168.7.6", "dhcpd_stop": "192.168.7.254"}
    )
    assert out == {
        "ip_subnet": "10.0.1.1/24",
        "dhcpd_start": "10.0.1.6",
        "dhcpd_stop": "10.0.1.254",
    }


def test_the_shape_a_tool_needs_survives() -> None:
    record = {
        "type": "udm",
        "version": "7.0.92",
        "enabled": True,
        "vlan": 20,
        "dst_port": "80,443",
        "purpose": "corporate",
        "system-stats": {"cpu": "11.7"},
        "ip_subnet": "",
        "vlan_enabled": None,
    }
    assert _clean(record) == {**record, "system-stats": {"cpu": "1.5"}}


def test_a_long_list_is_cut() -> None:
    assert len(_clean([{"port_idx": i} for i in range(50)])) == probe_mod.CAPTURE_LIST_LIMIT


def test_an_unknown_name_is_reported_and_can_be_allowed() -> None:
    body = {"zz_new_field": "Kitchen camera", "type": "zz-new-type"}
    first = probe_mod.Sanitiser(WORDS)
    first.body(body)
    assert first.unknown == {("field", "zz_new_field"), ("value of type", "zz-new-type")}

    allowed = WORDS | {"zz_new_field", "zz-new-type"}
    out = probe_mod.Sanitiser(allowed).body(body)
    assert out == {"zz_new_field": "text-1", "type": "zz-new-type"}


def test_a_secret_looking_value_is_not_repeated_on_the_terminal() -> None:
    clean = probe_mod.Sanitiser(WORDS)
    clean.body({"type": "hunter2-hunter2", "security": "correct horse battery"})
    assert clean.unknown == set()


# ---------------------------------------------------------------------------
# The second check, which does not trust the sanitiser
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {"name": "petes-laptop.lan"},
        {"petes-laptop.lan": 1},
        {"mac": "78:45:58:ab:cd:ef"},
        {"wan_ip": "81.2.69.142"},
        [["someone@example.org"]],
        {"version": "81.2.69.142/24"},
    ],
)
def test_the_final_check_refuses_text_the_sanitiser_missed(body: Any) -> None:
    with pytest.raises(probe_mod.NotCleanError):
        probe_mod.check_clean(body, WORDS)


def test_the_final_check_refuses_the_api_key_even_when_it_is_a_known_word() -> None:
    with pytest.raises(probe_mod.NotCleanError, match="API key"):
        probe_mod.check_clean({"type": KEY}, WORDS | {KEY}, KEY)


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------


def _console(seen: list[httpx.Request], *, wrong_key_status: int = 401) -> httpx.MockTransport:
    """Every list route answers one record full of things that must not come out."""
    record = {
        "_id": "65f1a2b3c4d5e6f708192a3b",
        "name": "Pete's network",
        "x_passphrase": "hunter2-hunter2",
        "mac": "78:45:58:ab:cd:ef",
        "wan_ip": "81.2.69.142",
        "type": "udm",
        "echoed_header": KEY,
    }

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.path
        if request.headers["X-API-Key"] != KEY:
            return httpx.Response(wrong_key_status, json={})
        if path.endswith("/v1/info"):
            return httpx.Response(200, json={"applicationVersion": "11.1.47"})
        if path.endswith("/v1/sites"):
            site = {"id": SITE_UUID, "internalReference": "petes-house"}
            return httpx.Response(200, json={"data": [site]})
        if path.endswith(probe_mod.CONTROL_ROUTE):
            return httpx.Response(404, json={})
        if path.endswith("/firewall/zone"):
            return httpx.Response(500, text="<html>console petes-house broke</html>")
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [record]})

    return httpx.MockTransport(handle)


@pytest.fixture
def seen(monkeypatch: pytest.MonkeyPatch, clean_unifi_env: None) -> list[httpx.Request]:
    requests: list[httpx.Request] = []
    _use(monkeypatch, _console(requests))
    monkeypatch.setenv("UNIFI_HOST", "console.test")
    monkeypatch.setenv("UNIFI_SITE", "petes-house")
    monkeypatch.setenv("UNIFI_API_KEY", KEY)
    return requests


def _use(monkeypatch: pytest.MonkeyPatch, transport: httpx.MockTransport) -> None:
    def fake(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs.pop("verify", None)
        return _CLIENT(*args, transport=transport, **kwargs)

    monkeypatch.setattr(probe_mod.httpx, "Client", fake)


CAPTURE = ["--capture", "--console", "UDM-SE"]


def test_the_command_prints_a_recording_the_loader_reads(
    seen: list[httpx.Request], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    assert probe_mod.main(CAPTURE) == probe_mod.EXIT_OK
    out = capsys.readouterr().out

    for private in ("pete", "hunter2", "78:45:58", "81.2.69", "65f1a2b3", KEY, "console.test"):
        assert private not in out.lower()
    assert {r.method for r in seen} == {"GET"}

    path = tmp_path / "udm-se.json"
    path.write_text(out, encoding="utf-8")
    fixture = console_fixtures.load(path)
    assert (fixture.synthetic, fixture.console, fixture.network_version) == (
        False,
        "UDM-SE",
        "11.1.47",
    )
    assert set(fixture.responses) == set(probe_mod.CAPTURE_ROUTES)
    broken = fixture.responses["/v2/api/site/{site}/firewall/zone"]
    assert (broken["status"], broken["body"]) == (500, None)


def test_the_command_prints_nothing_when_the_final_check_fails(
    seen: list[httpx.Request], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sanitiser that stops working must stop the command, not leak."""
    monkeypatch.setattr(probe_mod.Sanitiser, "body", lambda self, value, key="": value)
    assert probe_mod.main(CAPTURE) == probe_mod.EXIT_NOT_CLEAN
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "hunter2" not in captured.err and KEY not in captured.err


def test_the_command_does_not_record_when_a_control_fails(
    seen: list[httpx.Request], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _use(monkeypatch, _console([], wrong_key_status=200))
    assert probe_mod.main(CAPTURE) == probe_mod.EXIT_CONTROL_FAILED
    assert probe_mod.CAPTURE_FORMAT not in capsys.readouterr().out


@pytest.mark.parametrize("console", [None, "", "pete@example.org"])
def test_the_command_asks_for_the_console_model(
    seen: list[httpx.Request], console: str | None
) -> None:
    args = ["--capture"] if console is None else ["--capture", "--console", console]
    assert probe_mod.main(args) == probe_mod.EXIT_CONFIG
    assert seen == []


# ---------------------------------------------------------------------------
# Every recording in the repository
# ---------------------------------------------------------------------------

#: Read tool and the recorded route its answer comes from.
TOOL_ROUTES: dict[str, str] = {
    "get_system_info": "/api/s/{site}/stat/sysinfo",
    "get_site_health": "/api/s/{site}/stat/health",
    "list_devices": "/api/s/{site}/stat/device",
    "list_clients": "/api/s/{site}/stat/sta",
    "list_networks": "/api/s/{site}/rest/networkconf",
    "list_wlans": "/api/s/{site}/rest/wlanconf",
    "list_firewall_rules": "/api/s/{site}/rest/firewallrule",
    "list_firewall_groups": "/api/s/{site}/rest/firewallgroup",
    "list_port_profiles": "/api/s/{site}/rest/portconf",
    "list_port_forwards": "/api/s/{site}/rest/portforward",
    "list_routes": "/api/s/{site}/rest/routing",
    "list_firewall_zones": "/v2/api/site/{site}/firewall/zone",
    "list_firewall_policies": "/v2/api/site/{site}/firewall-policies",
    "list_traffic_rules": "/v2/api/site/{site}/trafficrules",
    "list_traffic_routes": "/v2/api/site/{site}/trafficroutes",
    "list_content_filters": "/v2/api/site/{site}/content-filtering",
    "list_ap_groups": "/v2/api/site/{site}/apgroups",
}


@pytest.fixture(params=console_fixtures.all_fixtures(), ids=lambda p: p.stem)
def fixture(request: pytest.FixtureRequest) -> console_fixtures.ConsoleFixture:
    return console_fixtures.load(request.param)


@pytest.fixture
async def recorded_server(
    fixture: console_fixtures.ConsoleFixture, real_settings: Settings
) -> AsyncIterator[FastMCP]:
    client = UniFiClient(host="gateway.test", api_key="test-api-key-1234")
    with respx.mock(assert_all_called=False) as router:
        router.route().mock(side_effect=fixture.handler())
        yield build_server(real_settings, unifi=client)
    await client.aclose()


def test_a_recording_is_clean_and_says_what_it_is(fixture: console_fixtures.ConsoleFixture) -> None:
    bodies = [r["body"] for r in fixture.responses.values()]
    probe_mod.check_clean(bodies, WORDS | fixture.allowed)
    assert fixture.synthetic is fixture.name.startswith("synthetic-")
    assert {r["method"] for r in fixture.responses.values()} == {"GET"}


async def test_every_read_tool_understands_the_recording(
    fixture: console_fixtures.ConsoleFixture, recorded_server: FastMCP
) -> None:
    for tool, route in TOOL_ROUTES.items():
        entry = fixture.responses[route]
        result = await _call(recorded_server, tool)
        if entry["status"] != 200:
            assert "error" in result, (tool, result)
            continue
        assert "error" not in result, (tool, result)
        recorded = entry["body"]["data"] if isinstance(entry["body"], dict) else entry["body"]
        if tool != "get_system_info":
            assert len(result) == len(recorded), tool


async def test_the_tools_that_combine_reads_understand_the_recording(
    fixture: console_fixtures.ConsoleFixture, recorded_server: FastMCP
) -> None:
    stats = await _call(recorded_server, "get_gateway_stats")
    assert {"mac", "model", "type", "cpu_pct"} <= set(stats)
    audit = await _call(recorded_server, "audit_open_ports")
    assert audit["wan_zone_resolved"] is True
    assert "firewall_policies_error" not in audit
    backup = await _call(recorded_server, "backup_config")
    assert backup["resources"]["networks"]


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("{", "not JSON"),
        ("[]", "not a mcp-unifi-capture file"),
        ('{"format": "other"}', "not a mcp-unifi-capture file"),
        ('{"format": "mcp-unifi-capture", "format_version": 2}', "format_version 2"),
        ('{"format": "mcp-unifi-capture", "format_version": 1}', "missing or malformed"),
    ],
)
def test_the_loader_refuses_a_file_it_cannot_read(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(console_fixtures.FixtureError, match=re.escape(message)):
        console_fixtures.load(path)


def test_the_repository_has_a_recording_to_test() -> None:
    assert console_fixtures.all_fixtures(), "the tests above would pass on nothing"
