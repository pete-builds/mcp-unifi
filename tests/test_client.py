"""Tests for the UniFi HTTP client (httpx mocked via respx)."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from mcp_unifi.clients.unifi import UniFiClient, UniFiError

BASE = "https://gateway.test:443/proxy/network/api/s/default"


@pytest.fixture
async def client() -> UniFiClient:
    c = UniFiClient(host="gateway.test", api_key="test-key", verify_ssl=False)
    yield c
    await c.aclose()


# ---------------------------------------------------------------------------
# Read endpoints
# ---------------------------------------------------------------------------


@respx.mock
async def test_list_devices_unwraps_data(client: UniFiClient) -> None:
    respx.get(f"{BASE}/stat/device").mock(
        return_value=httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"_id": "abc"}]})
    )
    result = await client.list_devices()
    assert result == [{"_id": "abc"}]


@respx.mock
async def test_list_networks_returns_empty_on_no_data(client: UniFiClient) -> None:
    respx.get(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"meta": {"rc": "ok"}, "data": []})
    )
    assert await client.list_networks() == []


@respx.mock
async def test_list_wlans(client: UniFiClient) -> None:
    respx.get(f"{BASE}/rest/wlanconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "w1", "name": "Home"}]})
    )
    result = await client.list_wlans()
    assert result[0]["name"] == "Home"


@respx.mock
async def test_list_firewall_rules(client: UniFiClient) -> None:
    respx.get(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "r1"}]})
    )
    assert (await client.list_firewall_rules())[0]["_id"] == "r1"


@respx.mock
async def test_list_port_profiles(client: UniFiClient) -> None:
    respx.get(f"{BASE}/rest/portconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "p1"}]})
    )
    assert (await client.list_port_profiles())[0]["_id"] == "p1"


# ---------------------------------------------------------------------------
# Write endpoints
# ---------------------------------------------------------------------------


@respx.mock
async def test_create_network_returns_first_record(client: UniFiClient) -> None:
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "n1", "name": "X"}]})
    )
    result = await client.create_network({"name": "X"})
    assert result == {"_id": "n1", "name": "X"}


@respx.mock
async def test_create_network_handles_dict_response(client: UniFiClient) -> None:
    respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(200, json={"_id": "n2", "name": "Y"})
    )
    result = await client.create_network({"name": "Y"})
    assert result == {"_id": "n2", "name": "Y"}


@respx.mock
async def test_create_network_handles_empty(client: UniFiClient) -> None:
    respx.post(f"{BASE}/rest/networkconf").mock(return_value=httpx.Response(200, json={"data": []}))
    assert await client.create_network({"name": "Z"}) == {}


@respx.mock
async def test_update_network_uses_put(client: UniFiClient) -> None:
    route = respx.put(f"{BASE}/rest/networkconf/n1").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "n1", "name": "P"}]})
    )
    result = await client.update_network("n1", {"name": "P"})
    assert route.called
    assert result["name"] == "P"


@respx.mock
async def test_delete_network(client: UniFiClient) -> None:
    respx.delete(f"{BASE}/rest/networkconf/n1").mock(
        return_value=httpx.Response(200, json={"data": []})
    )
    assert await client.delete_network("n1") is True


@respx.mock
async def test_create_wlan(client: UniFiClient) -> None:
    respx.post(f"{BASE}/rest/wlanconf").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "w1"}]})
    )
    result = await client.create_wlan({"name": "S"})
    assert result["_id"] == "w1"


@respx.mock
async def test_update_wlan_uses_put(client: UniFiClient) -> None:
    route = respx.put(f"{BASE}/rest/wlanconf/w1").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "w1", "name": "Renamed"}]})
    )
    result = await client.update_wlan("w1", {"name": "Renamed"})
    assert route.called
    assert result["name"] == "Renamed"


@respx.mock
async def test_delete_wlan(client: UniFiClient) -> None:
    respx.delete(f"{BASE}/rest/wlanconf/w1").mock(return_value=httpx.Response(200))
    assert await client.delete_wlan("w1") is True


@respx.mock
async def test_list_clients(client: UniFiClient) -> None:
    respx.get(f"{BASE}/stat/sta").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "c1", "mac": "aa:bb:cc:00:00:01"}]})
    )
    result = await client.list_clients()
    assert result[0]["_id"] == "c1"


@respx.mock
async def test_list_clients_empty(client: UniFiClient) -> None:
    respx.get(f"{BASE}/stat/sta").mock(return_value=httpx.Response(200, json={"data": []}))
    assert await client.list_clients() == []


@respx.mock
async def test_create_firewall_rule(client: UniFiClient) -> None:
    respx.post(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "r1"}]})
    )
    result = await client.create_firewall_rule({"name": "X"})
    assert result["_id"] == "r1"


@respx.mock
async def test_delete_firewall_rule(client: UniFiClient) -> None:
    respx.delete(f"{BASE}/rest/firewallrule/r1").mock(return_value=httpx.Response(200))
    assert await client.delete_firewall_rule("r1") is True


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


@respx.mock
async def test_4xx_raises_unifi_error(client: UniFiClient) -> None:
    respx.get(f"{BASE}/stat/device").mock(return_value=httpx.Response(401, text="Unauthorized"))
    with pytest.raises(UniFiError) as exc:
        await client.list_devices()
    assert "401" in str(exc.value)


@respx.mock
async def test_5xx_raises_unifi_error(client: UniFiClient) -> None:
    respx.get(f"{BASE}/rest/networkconf").mock(return_value=httpx.Response(503, text="Down"))
    with pytest.raises(UniFiError):
        await client.list_networks()


@respx.mock
async def test_5xx_get_retries_then_succeeds(client: UniFiClient) -> None:
    """A transient 503 on an idempotent GET is retried until it succeeds."""
    route = respx.get(f"{BASE}/rest/networkconf").mock(
        side_effect=[
            httpx.Response(503, text="upgrading"),
            httpx.Response(503, text="upgrading"),
            httpx.Response(200, json={"data": [{"_id": "n1"}]}),
        ]
    )
    result = await client.list_networks()
    assert result == [{"_id": "n1"}]
    # 1 initial + MAX_5XX_RETRIES (2) = 3 total attempts.
    assert route.call_count == 3


@respx.mock
async def test_5xx_get_exhausts_retries_then_raises(client: UniFiClient) -> None:
    """A persistent 5xx on a GET raises after the retry budget is spent."""
    route = respx.get(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(503, text="down")
    )
    with pytest.raises(UniFiError):
        await client.list_networks()
    assert route.call_count == 3


@respx.mock
async def test_5xx_write_is_not_retried(client: UniFiClient) -> None:
    """A 5xx on a write (POST) must NOT be retried — a retried write could
    double-apply under the dry-run/confirm/rollback model."""
    route = respx.post(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(503, text="down")
    )
    with pytest.raises(UniFiError):
        await client.create_network({"name": "x"})
    assert route.call_count == 1


@respx.mock
async def test_5xx_put_is_not_retried(client: UniFiClient) -> None:
    """A 5xx on a PUT update is issued exactly once (no replay)."""
    route = respx.put(f"{BASE}/rest/networkconf/n1").mock(
        return_value=httpx.Response(500, text="boom")
    )
    with pytest.raises(UniFiError):
        await client.update_network("n1", {"name": "x"})
    assert route.call_count == 1


@respx.mock
async def test_connection_error_retries_then_raises(client: UniFiClient) -> None:
    respx.get(f"{BASE}/stat/device").mock(side_effect=httpx.ConnectError("nope"))
    with pytest.raises(UniFiError) as exc:
        await client.list_devices()
    assert "connection failed" in str(exc.value).lower()


@respx.mock
async def test_verification_failure_is_not_retried(client: UniFiClient) -> None:
    """A rejected certificate cannot change between attempts; name the fix instead."""
    route = respx.get(f"{BASE}/stat/device").mock(
        side_effect=httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] self-signed")
    )
    with pytest.raises(UniFiError, match="TLS verification failed"):
        await client.list_devices()
    assert route.call_count == 1


@respx.mock
async def test_connection_error_succeeds_on_retry(client: UniFiClient) -> None:
    route = respx.get(f"{BASE}/stat/device").mock(
        side_effect=[httpx.ConnectError("nope"), httpx.Response(200, json={"data": []})]
    )
    result = await client.list_devices()
    assert result == []
    assert route.call_count == 2


@respx.mock
async def test_transport_error_raises_unifi_error(client: UniFiClient) -> None:
    respx.get(f"{BASE}/stat/device").mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(UniFiError) as exc:
        await client.list_devices()
    assert "transport error" in str(exc.value).lower()


@respx.mock
async def test_204_no_content_returns_none(client: UniFiClient) -> None:
    respx.delete(f"{BASE}/rest/networkconf/n1").mock(return_value=httpx.Response(204))
    assert await client.delete_network("n1") is True


def test_client_sends_api_key_header() -> None:
    """The client must put the API key in the X-API-Key header, never the URL."""
    c = UniFiClient(host="gateway.test", api_key="secret")
    assert c._client.headers["X-API-Key"] == "secret"
    assert c._client.headers["Accept"] == "application/json"


# ---------------------------------------------------------------------------
# Identifier hardening on the Network client's id-in-path methods
# ---------------------------------------------------------------------------


@respx.mock
async def test_update_wlan_rejects_path_traversal(client: UniFiClient) -> None:
    """``PUT /rest/wlanconf/{id}`` must not be steerable onto another collection."""
    escaped = respx.put(url__regex=r".*").mock(return_value=httpx.Response(200, json={"data": []}))
    with pytest.raises(UniFiError):
        await client.update_wlan("../networkconf/n1", {"name": "x"})
    assert not escaped.called


@respx.mock
async def test_get_setting_rejects_path_traversal(client: UniFiClient) -> None:
    escaped = respx.get(url__regex=r".*").mock(return_value=httpx.Response(200, json={"data": []}))
    with pytest.raises(UniFiError):
        await client.get_setting("../../self")
    assert not escaped.called


@respx.mock
async def test_delete_firewall_rule_rejects_empty_id(client: UniFiClient) -> None:
    """An empty id would turn ``DELETE /rest/firewallrule/{id}`` into a
    collection-level request."""
    escaped = respx.delete(url__regex=r".*").mock(return_value=httpx.Response(200, json={}))
    with pytest.raises(UniFiError):
        await client.delete_firewall_rule("")
    assert not escaped.called


# ---------------------------------------------------------------------------
# RemoteProtocolError: the connection dropped AFTER the request was sent
# (review 2026-09-08, finding 4)
# ---------------------------------------------------------------------------


@respx.mock
async def test_remote_protocol_error_retried_once_for_get(client: UniFiClient) -> None:
    route = respx.get(f"{BASE}/stat/device").mock(
        side_effect=[httpx.RemoteProtocolError("closed"), httpx.Response(200, json={"data": []})]
    )
    assert await client.list_devices() == []
    assert route.call_count == 2


@respx.mock
async def test_remote_protocol_error_not_retried_for_post(client: UniFiClient) -> None:
    """The controller may have committed the write before the connection
    dropped; sending it again would create a duplicate."""
    route = respx.post(f"{BASE}/rest/networkconf").mock(
        side_effect=[
            httpx.RemoteProtocolError("closed"),
            httpx.Response(200, json={"data": [{"_id": "n-new"}]}),
        ]
    )
    with pytest.raises(UniFiError) as exc:
        await client.create_network({"name": "Dup", "vlan": 70})
    assert route.call_count == 1
    assert "not retried" in str(exc.value)


@respx.mock
async def test_remote_protocol_error_not_retried_for_delete(client: UniFiClient) -> None:
    route = respx.delete(f"{BASE}/rest/networkconf/n-1").mock(
        side_effect=[httpx.RemoteProtocolError("closed"), httpx.Response(404)]
    )
    with pytest.raises(UniFiError):
        await client.delete_network("n-1")
    assert route.call_count == 1


@respx.mock
async def test_connect_error_still_retried_for_post(client: UniFiClient) -> None:
    """ConnectError means nothing was sent, so a write is safe to repeat."""
    route = respx.post(f"{BASE}/rest/networkconf").mock(
        side_effect=[
            httpx.ConnectError("nope"),
            httpx.Response(200, json={"data": [{"_id": "n-new"}]}),
        ]
    )
    assert (await client.create_network({"name": "Once", "vlan": 71}))["_id"] == "n-new"
    assert route.call_count == 2


# ---------------------------------------------------------------------------
# Zone-Based Firewall (v2) reads, issue #112
# ---------------------------------------------------------------------------

V2 = "https://gateway.test:443/proxy/network/v2/api/site/default"


@respx.mock
async def test_list_firewall_policies_reads_v2_bare_list(client: UniFiClient) -> None:
    """The v2 surface returns a bare list, not the legacy ``{"data": ...}`` envelope."""
    respx.get(f"{V2}/firewall-policies").mock(
        return_value=httpx.Response(200, json=[{"_id": "p1", "action": "ALLOW"}])
    )
    result = await client.list_firewall_policies()
    assert result == [{"_id": "p1", "action": "ALLOW"}]


@respx.mock
async def test_list_firewall_policies_empty_on_legacy_site(client: UniFiClient) -> None:
    """A site still on legacy rulesets answers 200 with ``[]`` (verified on 10.6.101)."""
    respx.get(f"{V2}/firewall-policies").mock(return_value=httpx.Response(200, json=[]))
    assert await client.list_firewall_policies() == []


@respx.mock
async def test_list_firewall_policies_4xx_raises(client: UniFiClient) -> None:
    """A missing route is an error, never a fabricated empty list."""
    respx.get(f"{V2}/firewall-policies").mock(return_value=httpx.Response(404, text="nope"))
    with pytest.raises(UniFiError) as exc:
        await client.list_firewall_policies()
    assert "404" in str(exc.value)


@respx.mock
async def test_list_firewall_zones_reads_v2_bare_list(client: UniFiClient) -> None:
    respx.get(f"{V2}/firewall/zone").mock(
        return_value=httpx.Response(200, json=[{"_id": "z1", "name": "WAN", "zone_key": "wan"}])
    )
    result = await client.list_firewall_zones()
    assert result[0]["zone_key"] == "wan"


@respx.mock
async def test_list_firewall_zones_4xx_raises(client: UniFiClient) -> None:
    respx.get(f"{V2}/firewall/zone").mock(return_value=httpx.Response(500, text="boom"))
    with pytest.raises(UniFiError):
        await client.list_firewall_zones()


# ---------------------------------------------------------------------------
# User records (issue #219: name and note writes)
# ---------------------------------------------------------------------------


@respx.mock
async def test_list_user_records_reads_list_user_once(client: UniFiClient) -> None:
    route = respx.get(f"{BASE}/list/user").mock(
        return_value=httpx.Response(
            200, json={"data": [{"_id": "u1", "mac": "aa:bb:cc:00:00:01"}, "junk"]}
        )
    )
    assert await client.list_user_records() == [{"_id": "u1", "mac": "aa:bb:cc:00:00:01"}]
    assert route.call_count == 1


@respx.mock
async def test_update_user_puts_only_the_patch(client: UniFiClient) -> None:
    route = respx.put(f"{BASE}/rest/user/u1").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "u1", "name": "New"}]})
    )
    result = await client.update_user("u1", {"name": "New", "noted": True})
    assert result == {"_id": "u1", "name": "New"}
    assert json.loads(route.calls.last.request.content) == {"name": "New", "noted": True}


@respx.mock
async def test_update_user_raises_on_a_refused_put(client: UniFiClient) -> None:
    respx.put(f"{BASE}/rest/user/u1").mock(
        return_value=httpx.Response(
            400, json={"meta": {"rc": "error", "msg": "api.err.InvalidPayload"}, "data": []}
        )
    )
    with pytest.raises(UniFiError, match="InvalidPayload"):
        await client.update_user("u1", {"name": ""})


async def test_update_user_refuses_a_path_shaped_id(client: UniFiClient) -> None:
    with pytest.raises(UniFiError):
        await client.update_user("../wlanconf/x", {"name": "x"})


# ---------------------------------------------------------------------------
# Truthful outcomes: writes whose result is unknown, refusals sent with a 200,
# and list reads that answered something other than a list
# ---------------------------------------------------------------------------


@respx.mock
async def test_a_write_that_times_out_after_sending_is_outcome_unknown(client: UniFiClient) -> None:
    from mcp_unifi.clients.errors import outcome_unknown

    respx.post(f"{BASE}/rest/firewallrule").mock(side_effect=httpx.ReadTimeout("read timed out"))
    with pytest.raises(UniFiError) as caught:
        await client.create_firewall_rule({"name": "x"})
    assert outcome_unknown(caught.value)
    assert "outcome is unknown" in str(caught.value)


@respx.mock
async def test_a_write_that_never_connected_is_a_plain_failure(client: UniFiClient) -> None:
    from mcp_unifi.clients.errors import outcome_unknown

    respx.post(f"{BASE}/rest/firewallrule").mock(side_effect=httpx.ConnectTimeout("no route"))
    with pytest.raises(UniFiError) as caught:
        await client.create_firewall_rule({"name": "x"})
    assert not outcome_unknown(caught.value)


@respx.mock
async def test_a_read_that_times_out_is_not_outcome_unknown(client: UniFiClient) -> None:
    from mcp_unifi.clients.errors import outcome_unknown

    respx.get(f"{BASE}/rest/firewallrule").mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(UniFiError) as caught:
        await client.list_firewall_rules()
    assert not outcome_unknown(caught.value)


@respx.mock
async def test_rc_error_with_a_200_raises_on_a_read(client: UniFiClient) -> None:
    respx.get(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(
            200, json={"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}
        )
    )
    with pytest.raises(UniFiError, match=r"api\.err\.NoPermission"):
        await client.list_firewall_rules()


@respx.mock
async def test_rc_error_with_a_200_raises_on_a_write(client: UniFiClient) -> None:
    respx.post(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(
            200, json={"meta": {"rc": "error", "msg": "api.err.InvalidPayload"}, "data": []}
        )
    )
    with pytest.raises(UniFiError, match="rc=error"):
        await client.create_firewall_rule({"name": "x"})


V2 = "https://gateway.test:443/proxy/network/v2/api/site/default"


@respx.mock
async def test_a_v2_list_read_answering_an_object_raises(client: UniFiClient) -> None:
    respx.get(f"{V2}/firewall-policies").mock(
        return_value=httpx.Response(200, json={"code": "api.err.Unknown", "message": "nope"})
    )
    with pytest.raises(UniFiError, match="where a list was expected"):
        await client.list_firewall_policies()


@respx.mock
async def test_a_v2_list_read_wrapped_in_data_is_read(client: UniFiClient) -> None:
    respx.get(f"{V2}/firewall-policies").mock(
        return_value=httpx.Response(200, json={"data": [{"_id": "p1", "action": "ALLOW"}]})
    )
    assert [p["_id"] for p in await client.list_firewall_policies()] == ["p1"]


@respx.mock
async def test_an_rc_error_refusal_never_echoes_a_sent_secret(client: UniFiClient) -> None:
    secret = "hunter2-wifi-passphrase"
    respx.post(f"{BASE}/rest/wlanconf").mock(
        return_value=httpx.Response(
            200,
            json={"meta": {"rc": "error", "msg": f"bad x_passphrase {secret}"}, "data": []},
        )
    )
    with pytest.raises(UniFiError) as caught:
        await client.create_wlan({"name": "w", "x_passphrase": secret})
    assert secret not in str(caught.value)
    assert secret not in caught.value.detail


@respx.mock
async def test_a_query_sent_as_post_that_times_out_is_a_failed_read(client: UniFiClient) -> None:
    from mcp_unifi.clients.errors import outcome_unknown

    respx.post(f"{BASE}/stat/session").mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(UniFiError) as caught:
        await client.get_client_sessions("aa:bb:cc:dd:ee:ff", 0, 1, 10)
    assert not outcome_unknown(caught.value)
    assert "outcome is unknown" not in str(caught.value)


@respx.mock
async def test_a_v2_list_with_entries_that_are_not_records_raises(client: UniFiClient) -> None:
    respx.get(f"{V2}/firewall-policies").mock(return_value=httpx.Response(200, json=["p1", "p2"]))
    with pytest.raises(UniFiError, match="not records"):
        await client.list_firewall_policies()


@respx.mock
async def test_a_v2_wrapper_carrying_rc_error_raises(client: UniFiClient) -> None:
    respx.get(f"{V2}/firewall-policies").mock(
        return_value=httpx.Response(200, json={"meta": {"rc": "error"}, "data": []})
    )
    with pytest.raises(UniFiError, match="rc=error"):
        await client.list_firewall_policies()


@pytest.mark.parametrize(("status", "unknown"), [(502, True), (504, True), (500, False)])
@respx.mock
async def test_a_gateway_error_on_a_write_is_outcome_unknown(
    client: UniFiClient, status: int, unknown: bool
) -> None:
    """UniFi OS's proxy answers 502/504 when the request may have reached the app."""
    from mcp_unifi.clients.errors import outcome_unknown

    respx.post(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(status))
    with pytest.raises(UniFiError) as caught:
        await client.create_firewall_rule({"name": "x"})
    assert outcome_unknown(caught.value) is unknown
    assert ("outcome is unknown" in str(caught.value)) is unknown


@respx.mock
async def test_a_gateway_error_on_a_read_is_a_failed_read(
    client: UniFiClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_unifi.clients import retry
    from mcp_unifi.clients.errors import outcome_unknown

    monkeypatch.setattr(retry, "BACKOFF_BASE_SECONDS", 0)
    respx.get(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(504))
    with pytest.raises(UniFiError) as caught:
        await client.list_firewall_rules()
    assert not outcome_unknown(caught.value)


@respx.mock
async def test_a_proxy_failure_on_a_write_sent_nothing(client: UniFiClient) -> None:
    from mcp_unifi.clients.errors import outcome_unknown

    respx.post(f"{BASE}/rest/firewallrule").mock(side_effect=httpx.ProxyError("tunnel refused"))
    with pytest.raises(UniFiError) as caught:
        await client.create_firewall_rule({"name": "x"})
    assert not outcome_unknown(caught.value)
