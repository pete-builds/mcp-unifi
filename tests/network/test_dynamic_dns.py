"""Tests for the Dynamic DNS tools in
``mcp_unifi.modules.network.dynamic_dns``.

The stub seeds Dynamic DNS empty (matching the live gateway), so the stub
tests exercise the full create -> read -> update -> delete round-trip from an
empty start. Real-mode tests assert the legacy ``/rest/dynamicdns`` wiring and
that the provider password is redacted in dry-run previews.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients.stubs import StubState
from tests.network.conftest import BASE, _call

_CREATE_ARGS = {
    "service": "namecheap",
    "host_name": "home.example.com",
    "login": "example.com",
    "password": "dyndns-token-value",
}


# ---------------------------------------------------------------------------
# Stub mode — empty start, then round-trip
# ---------------------------------------------------------------------------


async def test_list_dynamic_dns_starts_empty(stub_server: FastMCP) -> None:
    entries = await _call(stub_server, "list_dynamic_dns")
    assert entries == []


async def test_create_dynamic_dns_stub(stub_server: FastMCP, stub_state: StubState) -> None:
    result = await _call(stub_server, "create_dynamic_dns", dict(_CREATE_ARGS))
    assert result["service"] == "namecheap"
    assert result["host_name"] == "home.example.com"
    # The provider password must NOT come back in cleartext. This assertion
    # used to read `== "dyndns-token-value"`, i.e. the test encoded the leak as
    # expected behaviour while the docstring promised redaction (fixed 0.18.0).
    assert result["x_password"] == "[REDACTED]"
    assert "dyndns-token-value" not in json.dumps(result)
    assert result["interface"] == "wan"
    assert result["enabled"] is True
    assert len(stub_state.list_dynamic_dns()) == 1


async def test_create_dynamic_dns_with_custom_server(stub_server: FastMCP) -> None:
    result = await _call(
        stub_server,
        "create_dynamic_dns",
        {**_CREATE_ARGS, "service": "custom", "server": "ddns.example.net"},
    )
    assert result["server"] == "ddns.example.net"


async def test_create_dynamic_dns_dry_run_redacts_password(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    result = await _call(stub_server, "create_dynamic_dns", {**_CREATE_ARGS, "dry_run": True})
    assert result["dry_run"] is True
    assert result["would_create"]["dynamic_dns"]["x_password"] == "[REDACTED]"
    assert "dyndns-token-value" not in json.dumps(result)
    assert stub_state.list_dynamic_dns() == []


async def test_get_dynamic_dns_details_stub(stub_server: FastMCP, stub_state: StubState) -> None:
    created = await _call(stub_server, "create_dynamic_dns", dict(_CREATE_ARGS))
    result = await _call(stub_server, "get_dynamic_dns_details", {"ddns_id": created["_id"]})
    assert result["_id"] == created["_id"]
    assert result["host_name"] == "home.example.com"


async def test_get_dynamic_dns_details_missing(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "get_dynamic_dns_details", {"ddns_id": "ghost"})
    assert "error" in result
    assert "not found" in result["error"]


async def test_update_dynamic_dns_stub(stub_server: FastMCP) -> None:
    created = await _call(stub_server, "create_dynamic_dns", dict(_CREATE_ARGS))
    result = await _call(
        stub_server,
        "update_dynamic_dns",
        {"ddns_id": created["_id"], "updates": {"enabled": False}},
    )
    assert result["enabled"] is False
    assert result["host_name"] == "home.example.com"


async def test_update_dynamic_dns_dry_run_redacts_password(stub_server: FastMCP) -> None:
    created = await _call(stub_server, "create_dynamic_dns", dict(_CREATE_ARGS))
    result = await _call(
        stub_server,
        "update_dynamic_dns",
        {
            "ddns_id": created["_id"],
            "updates": {"x_password": "new-secret-token"},
            "dry_run": True,
        },
    )
    assert result["dry_run"] is True
    assert result["would_update"]["patch"]["x_password"] == "[REDACTED]"
    assert "new-secret-token" not in json.dumps(result)


async def test_update_dynamic_dns_empty_updates(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "update_dynamic_dns", {"ddns_id": "x", "updates": {}})
    assert "error" in result


async def test_update_dynamic_dns_missing(stub_server: FastMCP) -> None:
    result = await _call(
        stub_server,
        "update_dynamic_dns",
        {"ddns_id": "ghost", "updates": {"enabled": False}},
    )
    assert "error" in result
    assert "not found" in result["error"]


async def test_delete_dynamic_dns_round_trip(stub_server: FastMCP, stub_state: StubState) -> None:
    created = await _call(stub_server, "create_dynamic_dns", dict(_CREATE_ARGS))
    did = created["_id"]
    preview = await _call(stub_server, "delete_dynamic_dns", {"ddns_id": did})
    assert preview["preview"] is True
    assert preview["resource"]["_id"] == did
    assert any(d["_id"] == did for d in stub_state.list_dynamic_dns())  # not deleted yet
    result = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    assert result["deleted"] is True
    assert result["ddns_id"] == did
    assert not any(d["_id"] == did for d in stub_state.list_dynamic_dns())


async def test_delete_dynamic_dns_dry_run(stub_server: FastMCP, stub_state: StubState) -> None:
    # The dry run resolves the config like the preview does, so it needs one.
    stub_state.dynamic_dns.append({"_id": "x", "service": "noip", "host_name": "h.example"})
    result = await _call(stub_server, "delete_dynamic_dns", {"ddns_id": "x", "dry_run": True})
    assert result["dry_run"] is True
    assert result["would_delete"]["ddns_id"] == "x"


async def test_delete_dynamic_dns_missing(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "delete_dynamic_dns", {"ddns_id": "ghost"})
    assert "error" in result
    assert "not found" in result["error"]


# ---------------------------------------------------------------------------
# Real mode
# ---------------------------------------------------------------------------


@respx.mock
async def test_real_list_dynamic_dns(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/rest/dynamicdns").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "dd1", "host_name": "h"}]})
    )
    result = await _call(real_server, "list_dynamic_dns")
    assert result[0]["_id"] == "dd1"


@respx.mock
async def test_real_create_dynamic_dns(real_server: FastMCP) -> None:
    captured: dict[str, Any] = {}

    def capture(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"data": [{"_id": "dd2"}]})

    respx.post(f"{BASE}/rest/dynamicdns").mock(side_effect=capture)
    result = await _call(real_server, "create_dynamic_dns", dict(_CREATE_ARGS))
    assert result["_id"] == "dd2"
    assert captured["body"]["service"] == "namecheap"
    assert captured["body"]["host_name"] == "home.example.com"
    assert captured["body"]["x_password"] == "dyndns-token-value"


@respx.mock
async def test_real_update_dynamic_dns(real_server: FastMCP) -> None:
    respx.put(f"{BASE}/rest/dynamicdns/dd1").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "dd1", "enabled": False}]})
    )
    result = await _call(
        real_server, "update_dynamic_dns", {"ddns_id": "dd1", "updates": {"enabled": False}}
    )
    assert result["enabled"] is False


@respx.mock
async def test_real_delete_dynamic_dns(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/rest/dynamicdns").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "dd1", "host_name": "h"}]})
    )
    respx.delete(f"{BASE}/rest/dynamicdns/dd1").mock(return_value=httpx.Response(200))
    preview = await _call(real_server, "delete_dynamic_dns", {"ddns_id": "dd1"})
    assert preview["preview"] is True
    result = await _call(real_server, "confirm_destructive_action", {"token": preview["token"]})
    assert result["deleted"] is True


@respx.mock
async def test_real_list_dynamic_dns_handles_500(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/rest/dynamicdns").mock(return_value=httpx.Response(500))
    result = await _call(real_server, "list_dynamic_dns")
    assert "error" in result


@respx.mock
async def test_real_create_dynamic_dns_handles_500(real_server: FastMCP) -> None:
    respx.post(f"{BASE}/rest/dynamicdns").mock(return_value=httpx.Response(500))
    result = await _call(real_server, "create_dynamic_dns", dict(_CREATE_ARGS))
    assert "error" in result


@respx.mock
async def test_real_update_dynamic_dns_handles_500(real_server: FastMCP) -> None:
    respx.put(f"{BASE}/rest/dynamicdns/dd1").mock(return_value=httpx.Response(500))
    result = await _call(
        real_server, "update_dynamic_dns", {"ddns_id": "dd1", "updates": {"enabled": False}}
    )
    assert "error" in result


@respx.mock
async def test_real_get_dynamic_dns_details_handles_500(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/rest/dynamicdns").mock(return_value=httpx.Response(500))
    result = await _call(real_server, "get_dynamic_dns_details", {"ddns_id": "dd1"})
    assert "error" in result


@respx.mock
async def test_real_delete_dynamic_dns_handles_500_on_lookup(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/rest/dynamicdns").mock(return_value=httpx.Response(500))
    result = await _call(real_server, "delete_dynamic_dns", {"ddns_id": "dd1"})
    assert "error" in result


async def test_create_dynamic_dns_custom_requires_server(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """``server`` is documented as required for ``service="custom"`` but was
    never checked, so the config was created with nowhere to send updates."""
    before = list(stub_state.dynamic_dns)
    args = {"service": "custom", "host_name": "a.example.com", "login": "l", "password": "p"}
    for dry_run in (True, False):
        result = await _call(stub_server, "create_dynamic_dns", {**args, "dry_run": dry_run})
        assert "requires server" in result.get("error", ""), result
    assert stub_state.dynamic_dns == before

    ok = await _call(
        stub_server,
        "create_dynamic_dns",
        {**args, "server": "ddns.example.net", "dry_run": True},
    )
    assert ok.get("dry_run") is True


# ---------------------------------------------------------------------------
# A custom update URL with the provider's token in it
# ---------------------------------------------------------------------------

_TOKEN = "url-token-1234"
_URL = f"ddns.example.net/update?hostname=%h&myip=%i&token={_TOKEN}"
_SHOWN = "ddns.example.net/[REDACTED]"
_CUSTOM = {**_CREATE_ARGS, "service": "custom", "server": _URL}


async def test_the_token_in_an_update_url_is_written_but_never_returned(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    preview = await _call(stub_server, "create_dynamic_dns", {**_CUSTOM, "dry_run": True})
    assert preview["would_create"]["dynamic_dns"]["server"] == _SHOWN
    created = await _call(stub_server, "create_dynamic_dns", dict(_CUSTOM))
    assert created["server"] == _SHOWN
    by_id = {"ddns_id": created["_id"]}
    assert (await _call(stub_server, "list_dynamic_dns"))[0]["server"] == _SHOWN
    assert (await _call(stub_server, "get_dynamic_dns_details", by_id))["server"] == _SHOWN
    # The controller got the real URL, and an update of another field keeps it.
    updated = await _call(
        stub_server, "update_dynamic_dns", {**by_id, "updates": {"enabled": False}}
    )
    assert updated["server"] == _SHOWN
    assert stub_state.list_dynamic_dns()[0]["server"] == _URL
    # A new real URL is written, and previewed masked.
    new = {**by_id, "updates": {"server": _URL.replace("1234", "5678")}}
    preview = await _call(stub_server, "update_dynamic_dns", {**new, "dry_run": True})
    assert preview["would_update"]["patch"]["server"] == _SHOWN
    await _call(stub_server, "update_dynamic_dns", new)
    assert stub_state.list_dynamic_dns()[0]["server"].endswith("url-token-5678")


@pytest.mark.parametrize(
    "field",
    [
        {"server": "ddns.example.net/[REDACTED]"},
        {"Server": "ddns.example.net/***"},
        {"server": "[REDACTED]"},
        {"x_password": "[REDACTED]"},
        {"X_Password": "***"},
        {"x_password": "<redacted-on-backup>"},
    ],
    ids=str,
)
async def test_a_marker_is_never_written_back(
    stub_server: FastMCP, stub_state: StubState, field: dict[str, str]
) -> None:
    created = await _call(stub_server, "create_dynamic_dns", dict(_CUSTOM))
    updates = {"ddns_id": created["_id"], "updates": {**field, "enabled": False}}
    for dry_run in (True, False):
        refused = await _call(stub_server, "update_dynamic_dns", {**updates, "dry_run": dry_run})
        assert "nothing was written" in refused["error"]
    record = stub_state.list_dynamic_dns()[0]
    assert (record["server"], record["enabled"]) == (_URL, True)
    assert record["x_password"] == _CREATE_ARGS["password"]


@pytest.mark.parametrize(
    "argument", [{"server": "ddns.example.net/[REDACTED]"}, {"password": "[REDACTED]"}], ids=str
)
async def test_a_marker_is_never_written_by_a_create(
    stub_server: FastMCP, stub_state: StubState, argument: dict[str, str]
) -> None:
    refused = await _call(stub_server, "create_dynamic_dns", {**_CUSTOM, **argument})
    assert "nothing was written" in refused["error"]
    assert stub_state.list_dynamic_dns() == []
