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
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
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


@pytest.mark.parametrize("field", ["pin", "door_pin", "unlockPin", "otp"])
@pytest.mark.parametrize("value", [1234, "1234"])
def test_a_code_is_redacted_even_as_a_small_number(field: str, value: Any) -> None:
    out = probe_mod.Sanitiser(WORDS | {field}).body({field: value})
    assert out == {field: "<redacted>"}


def test_an_allowed_x_field_still_loses_its_value() -> None:
    """``x_`` is how the console marks a secret, so ``--allow`` keeps only the name."""
    out = probe_mod.Sanitiser(WORDS | {"x_new_thing"}).body({"x_new_thing": 4711})
    assert out == {"x_new_thing": "<redacted>"}


@pytest.mark.parametrize("field", ["lat", "lng", "latitude", "geo_info"])
def test_a_whole_number_location_is_replaced_in_a_known_field(field: str) -> None:
    assert probe_mod.Sanitiser(WORDS | {field}).body({field: -76}) == {field: 1}


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        ("80,443,8000-8100", True),
        ("65535", True),
        ("65536", False),
        ("607-555-1234", False),
        ("80,", False),
    ],
)
def test_a_port_field_keeps_only_ports(text: str, kept: bool) -> None:
    assert (_clean({"dst_port": text}) == {"dst_port": text}) is kept
    if not kept:
        with pytest.raises(probe_mod.NotCleanError):
            probe_mod.check_clean({"dst_port": text}, WORDS)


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


@pytest.mark.parametrize("kind", ["ugw", "udm", "uxg"])
def test_a_long_device_list_keeps_the_gateway(kind: str) -> None:
    out = _clean([{"type": "uap"}] * 9 + [{"type": kind}])
    assert len(out) == probe_mod.CAPTURE_LIST_LIMIT
    assert {"type": kind} in out


def test_an_unknown_name_is_reported_and_can_be_allowed() -> None:
    body = {"zz_new_field": "Kitchen camera", "type": "zz-new-type"}
    first = probe_mod.Sanitiser(WORDS)
    first.body(body)
    assert first.unknown == {("field", "zz_new_field"), ("value of type", "zz-new-type")}

    allowed = WORDS | {"zz_new_field", "zz-new-type"}
    out = probe_mod.Sanitiser(allowed).body(body)
    assert out == {"zz_new_field": "text-1", "type": "zz-new-type"}


def test_a_value_that_could_be_private_is_reported_by_field_only(
    capsys: pytest.CaptureFixture[str],
) -> None:
    clean = probe_mod.Sanitiser(WORDS)
    clean.body({"type": "hunter2-hunter2", "model": "U9PG4"})
    assert clean.unknown == {("value of type", ""), ("value of model", "")}

    probe_mod._explain_unknown(clean.unknown)
    err = capsys.readouterr().err
    assert "value of model: (not shown)" in err
    assert "--allow" in err
    assert "hunter2" not in err and "U9PG4" not in err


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
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "control check failed" in captured.err
    assert "pete" not in captured.err.lower()


def test_a_site_that_is_not_found_is_not_named(
    seen: list[httpx.Request], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """People paste this message into an issue."""
    monkeypatch.setenv("UNIFI_SITE", "petes-other-house")
    assert probe_mod.main(CAPTURE) == probe_mod.EXIT_CONFIG
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "UNIFI_SITE" in captured.err and "petes" not in captured.err


def _key_with_a_line_break(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_API_KEY", "real-key-0123\n456789abcdef")

    def refuse(request: httpx.Request) -> httpx.Response:
        # What the real transport says about such a header.
        value = request.headers["X-API-Key"].encode()
        raise httpx.LocalProtocolError(f"Illegal header value {value!r}")

    _use(monkeypatch, httpx.MockTransport(refuse))


def _certificate_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("certificate is not valid for 'petes-gateway.lan'")

    _use(monkeypatch, httpx.MockTransport(refuse))


def _bad_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_PORT", "petes-port")


def _missing_key_file(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_API_KEY_FILE", "/nowhere/petes-key")


@pytest.mark.parametrize("args", [CAPTURE, []], ids=["capture", "probe"])
@pytest.mark.parametrize(
    ("setup", "error"),
    [
        (_key_with_a_line_break, "LocalProtocolError"),
        (_certificate_mismatch, "ConnectError"),
        (_bad_port, "InvalidURL"),
        (_missing_key_file, "FileNotFoundError"),
    ],
)
def test_an_error_is_named_without_its_text(
    seen: list[httpx.Request],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    setup: Callable[[pytest.MonkeyPatch], None],
    error: str,
    args: list[str],
) -> None:
    """The text of these errors can hold the API key, the host or a path."""
    setup(monkeypatch)
    assert probe_mod.main(args) == probe_mod.EXIT_CONFIG
    captured = capsys.readouterr()
    assert captured.out == ""
    assert error in captured.err
    assert "petes" not in captured.err and "456789" not in captured.err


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


def _change(route: str, *, status: int = 200, body: Any = None) -> Any:
    def change(fixture: console_fixtures.ConsoleFixture) -> console_fixtures.ConsoleFixture:
        entry = {**fixture.responses[route], "status": status, "body": body}
        return replace(fixture, responses={**fixture.responses, route: entry})

    return change


_DEVICES = "/api/s/{site}/stat/device"
_OK = {"rc": "ok"}

BACKUP_LISTS = ("wlanconf", "firewallrule", "firewallgroup", "portconf", "portforward")

#: What another console may answer. A contributor's file must not need a code
#: change here because their site has no zones or their model has no route.
OTHER_CONSOLES: dict[str, Any] = {
    "as recorded": lambda fixture: fixture,
    "no zones": _change("/v2/api/site/{site}/firewall/zone", body=[]),
    "no zone route": _change("/v2/api/site/{site}/firewall/zone", status=404),
    "no policy route": _change("/v2/api/site/{site}/firewall-policies", status=404),
    "no legacy rules route": _change("/api/s/{site}/rest/firewallrule", status=400),
    "no devices": _change(_DEVICES, body={"meta": _OK, "data": []}),
    "no gateway": _change(_DEVICES, body={"meta": _OK, "data": [{"type": "uap"}]}),
    "a UXG": _change(_DEVICES, body={"meta": _OK, "data": [{"type": "uxg", "mac": "text-1"}]}),
}


@pytest.fixture(params=console_fixtures.all_fixtures(), ids=lambda p: p.stem)
def fixture(request: pytest.FixtureRequest) -> console_fixtures.ConsoleFixture:
    return console_fixtures.load(request.param)


@pytest.fixture(params=OTHER_CONSOLES.values(), ids=OTHER_CONSOLES.keys())
def answers(
    request: pytest.FixtureRequest, fixture: console_fixtures.ConsoleFixture
) -> console_fixtures.ConsoleFixture:
    changed: console_fixtures.ConsoleFixture = request.param(fixture)
    return changed


@pytest.fixture
async def recorded_server(
    answers: console_fixtures.ConsoleFixture, real_settings: Settings
) -> AsyncIterator[FastMCP]:
    client = UniFiClient(host="gateway.test", api_key="test-api-key-1234")
    with respx.mock(assert_all_called=False) as router:
        router.route().mock(side_effect=answers.handler())
        yield build_server(real_settings, unifi=client)
    await client.aclose()


def _unexplained(bodies: Any, words: frozenset[str]) -> list[str]:
    """Text in a recording that neither the source nor its ``allowed`` list has."""
    out = set()
    for key, text in probe_mod._texts(bodies):
        try:
            probe_mod.check_clean({key: text} if key else [text], words | {key})
        except probe_mod.NotCleanError:
            out.add(text)
    return sorted(out)


def test_a_recording_is_clean_and_says_what_it_is(fixture: console_fixtures.ConsoleFixture) -> None:
    bodies = [r["body"] for r in fixture.responses.values()]
    assert _unexplained(bodies, WORDS | fixture.allowed) == [], (
        "This text is not in the source. If a refactor removed a UniFi word, add it to "
        '"allowed" in the recording. If it came with a new recording, it may be private.'
    )
    assert fixture.synthetic is fixture.name.startswith("synthetic-")
    assert {r["method"] for r in fixture.responses.values()} == {"GET"}


def test_a_word_the_source_loses_is_named_and_allowed_repairs_it() -> None:
    body = [{"old_field": True, "type": "old-type", "name": "text-1"}]
    words = frozenset({"type", "name"})
    assert _unexplained(body, words) == ["old-type", "old_field"]
    assert _unexplained(body, words | {"old-type", "old_field"}) == []


def _records(answers: console_fixtures.ConsoleFixture, route: str) -> list[Any]:
    entry = answers.responses[route]
    if entry["status"] != 200:
        return []
    body = entry["body"]
    return list(body["data"] if isinstance(body, dict) else body)


def _failed(answers: console_fixtures.ConsoleFixture, *routes: str) -> bool:
    return any(answers.responses[route]["status"] != 200 for route in routes)


async def test_every_read_tool_understands_the_recording(
    answers: console_fixtures.ConsoleFixture, recorded_server: FastMCP
) -> None:
    for tool, route in TOOL_ROUTES.items():
        result = await _call(recorded_server, tool)
        assert ("error" in result) is _failed(answers, route), (tool, result)
        if tool != "get_system_info" and "error" not in result:
            assert len(result) == len(_records(answers, route)), tool


async def test_gateway_statistics_follow_the_recording(
    answers: console_fixtures.ConsoleFixture, recorded_server: FastMCP
) -> None:
    stats = await _call(recorded_server, "get_gateway_stats")
    assert ("error" in stats) is _failed(answers, _DEVICES)
    # ``uxg`` is left out on purpose: the tool answers {} for it today.
    if any(d.get("type") in ("ugw", "udm") for d in _records(answers, _DEVICES)):
        assert {"mac", "model", "type", "cpu_pct"} <= set(stats)


async def test_the_exposure_audit_follows_the_recording(
    answers: console_fixtures.ConsoleFixture, recorded_server: FastMCP
) -> None:
    zones, policies = (
        "/v2/api/site/{site}/firewall/zone",
        "/v2/api/site/{site}/firewall-policies",
    )
    audit = await _call(recorded_server, "audit_open_ports")
    if _failed(answers, "/api/s/{site}/rest/firewallrule", "/api/s/{site}/rest/portforward"):
        assert "error" in audit
        return
    assert "error" not in audit
    assert ("firewall_policies_error" in audit) is _failed(answers, zones, policies)
    if not _failed(answers, zones, policies):
        keys = {str(z.get("zone_key")).lower() for z in _records(answers, zones)}
        assert audit["wan_zone_resolved"] or not keys & {"external", "wan"}


async def test_a_backup_follows_the_recording(
    answers: console_fixtures.ConsoleFixture, recorded_server: FastMCP
) -> None:
    networks = "/api/s/{site}/rest/networkconf"
    needed = [
        networks,
        "/api/s/{site}/list/user",
        *(f"/api/s/{{site}}/rest/{name}" for name in BACKUP_LISTS),
    ]
    backup = await _call(recorded_server, "backup_config")
    if _failed(answers, *needed):
        assert "error" in backup
    else:
        assert len(backup["resources"]["networks"]) == len(_records(answers, networks))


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
