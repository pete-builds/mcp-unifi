"""Tests for ``mcp_unifi.modules.network.observability``.

Split from the pre-Step-5 ``tests/test_tools.py``. Bodies are unchanged.
"""

from __future__ import annotations

import httpx
import pytest
import respx
from fastmcp import FastMCP
from fastmcp.exceptions import ValidationError

from mcp_unifi.clients.stubs import StubState
from tests.network.conftest import BASE, _call

# ---------------------------------------------------------------------------
# Stub mode
# ---------------------------------------------------------------------------


async def test_get_site_health_stub(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "get_site_health")
    subsystems = {h["subsystem"] for h in result}
    assert {"wan", "lan", "wlan"} <= subsystems


async def test_get_wan_status_stub(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "get_wan_status")
    assert result["subsystem"] == "wan"
    assert "xput_up" in result and "xput_down" in result


async def test_list_events_stub(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "list_events", {"limit": 1})
    assert result["source"].startswith("stub mode")
    assert len(result["events"]) <= 1
    assert result["returned"] == len(result["events"])


async def test_list_events_invalid_limit(stub_server: FastMCP) -> None:
    # Refused by the input schema before the tool body runs.
    with pytest.raises(ValidationError, match="limit"):
        await _call(stub_server, "list_events", {"limit": 0})


async def test_list_alarms_stub(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "list_alarms", {"limit": 50, "archived": False})
    assert result["source"].startswith("stub mode")
    assert isinstance(result["alarms"], list)


async def test_list_alarms_invalid_limit(stub_server: FastMCP) -> None:
    # Refused by the input schema before the tool body runs.
    with pytest.raises(ValidationError, match="limit"):
        await _call(stub_server, "list_alarms", {"limit": 0})


async def test_speedtest_round_trip_stub(stub_server: FastMCP) -> None:
    before = await _call(stub_server, "get_speedtest_results", {"limit": 100})
    triggered = await _call(stub_server, "trigger_speedtest")
    # An acknowledgement only: the real controller has not finished measuring
    # yet, so the result is read back, never returned by the trigger.
    assert triggered == {"started": True}
    results = await _call(stub_server, "get_speedtest_results", {"limit": 100})
    assert len(results) == len(before) + 1
    # The new run is the newest row, and rows carry the documented keys.
    assert results[0]["time"] >= before[0]["time"]
    assert {"time", "xput_up", "xput_download", "latency", "server"} <= set(results[0])


async def test_get_speedtest_results_invalid_limit(stub_server: FastMCP) -> None:
    # Refused by the input schema before the tool body runs.
    with pytest.raises(ValidationError, match="limit"):
        await _call(stub_server, "get_speedtest_results", {"limit": 0})


async def test_list_top_talkers_stub(stub_server: FastMCP, stub_state: StubState) -> None:
    result = await _call(stub_server, "list_top_talkers", {"limit": 3})
    # The seed has more than three clients, so the limit is what trims this.
    assert len(stub_state.clients) > 3
    assert len(result) == 3
    totals = [r["total_bytes"] for r in result]
    assert totals == sorted(totals, reverse=True)
    assert all(r["total_bytes"] == r["tx_bytes"] + r["rx_bytes"] for r in result)
    assert set(result[0]) == {"mac", "hostname", "ip", "tx_bytes", "rx_bytes", "total_bytes"}
    # The first row is the busiest client in the seed, not merely the first one.
    busiest = max(stub_state.clients, key=lambda c: c["tx_bytes"] + c["rx_bytes"])
    assert result[0]["mac"] == busiest["mac"]


async def test_list_top_talkers_invalid_limit(stub_server: FastMCP) -> None:
    # Refused by the input schema before the tool body runs.
    with pytest.raises(ValidationError, match="limit"):
        await _call(stub_server, "list_top_talkers", {"limit": 0})


async def test_audit_open_ports_stub(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "audit_open_ports")
    assert "port_forwards" in result
    assert "wan_accept_rules" in result
    assert "wan_accept_policies" in result
    assert "summary" in result
    # The seed carries one legacy rule and one RESPOND_ONLY zone policy, so
    # the controller reads as running both models, and the return-traffic
    # policy is excluded but counted rather than hidden.
    assert result["firewall_model"] == "mixed"
    assert result["wan_zone_resolved"] is True
    assert result["wan_accept_policies"] == []
    assert result["return_traffic_policies_excluded"] == 1
    assert "firewall_policies_error" not in result
    # The seed has one HTTPS->NAS forward and one established/related WAN_IN
    # rule (filtered out). Audit should surface the forward, no accept rules.
    assert len(result["port_forwards"]) >= 1
    assert all(
        not (r.get("state_established") and r.get("state_related"))
        for r in result["wan_accept_rules"]
    )


async def test_audit_open_ports_flags_wan_accept_rule(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    stub_state.create_firewall_rule(
        {
            "name": "Open SSH from anywhere",
            "ruleset": "WAN_IN",
            "rule_index": 2100,
            "action": "accept",
            "enabled": True,
            "protocol": "tcp",
        }
    )
    result = await _call(stub_server, "audit_open_ports")
    names = [r["name"] for r in result["wan_accept_rules"]]
    assert "Open SSH from anywhere" in names


def _policy(
    name: str,
    *,
    src: str,
    dst: str,
    action: str = "ALLOW",
    enabled: bool = True,
    predefined: bool = False,
    connection_state_type: str = "ALL",
    origin_type: str | None = None,
    origin_id: str | None = None,
) -> dict[str, object]:
    endpoint = {
        "matching_target": "ANY",
        "port_matching_type": "ANY",
        "match_opposite_ports": False,
    }
    record: dict[str, object] = {
        "_id": name.lower().replace(" ", "-"),
        "name": name,
        "action": action,
        "enabled": enabled,
        "predefined": predefined,
        "connection_state_type": connection_state_type,
        "index": 20000,
        "protocol": "all",
        "source": {"zone_id": src, **endpoint},
        "destination": {"zone_id": dst, **endpoint},
    }
    if origin_type is not None:
        record["origin_type"] = origin_type
    if origin_id is not None:
        record["origin_id"] = origin_id
    return record


def _zone_ids(stub_state: StubState) -> dict[str, str]:
    return {z["zone_key"]: z["_id"] for z in stub_state.list_firewall_zones()}


async def test_audit_open_ports_flags_wan_allow_policy(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """Issue #112: a Zone-Based Firewall site must not read as 0 WAN accepts."""
    zones = _zone_ids(stub_state)
    stub_state.firewall_policies.append(
        _policy("Open SSH from WAN", src=zones["wan"], dst=zones["lan"])
    )
    result = await _call(stub_server, "audit_open_ports")
    flagged = {p["name"]: p for p in result["wan_accept_policies"]}
    assert "Open SSH from WAN" in flagged
    assert flagged["Open SSH from WAN"]["source_zone"] == "WAN"
    assert flagged["Open SSH from WAN"]["destination_zone"] == "LAN"
    assert "1 WAN allow policy(ies)" in result["summary"]


async def test_audit_open_ports_ignores_non_exposing_policies(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    zones = _zone_ids(stub_state)
    stub_state.firewall_policies.extend(
        [
            _policy("LAN to WAN", src=zones["lan"], dst=zones["wan"]),
            _policy("Disabled WAN allow", src=zones["wan"], dst=zones["lan"], enabled=False),
            _policy("WAN block", src=zones["wan"], dst=zones["lan"], action="BLOCK"),
        ]
    )
    result = await _call(stub_server, "audit_open_ports")
    assert result["wan_accept_policies"] == []


async def test_audit_open_ports_says_when_wan_zone_is_unresolved(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """Policies with no identifiable WAN zone are reported as unclassified, not clean."""
    stub_state.firewall_zones.clear()
    stub_state.firewall_policies.append(_policy("Mystery", src="zone-x", dst="zone-y"))
    result = await _call(stub_server, "audit_open_ports")
    assert result["wan_zone_resolved"] is False
    assert result["wan_accept_policies"] == []
    assert "WAN zone unresolved" in result["summary"]


# ---------------------------------------------------------------------------
# Real mode
# ---------------------------------------------------------------------------


@respx.mock
async def test_real_get_site_health(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/stat/health").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {"subsystem": "wan", "status": "ok"},
                    {"subsystem": "lan", "status": "ok"},
                ]
            },
        )
    )
    result = await _call(real_server, "get_site_health")
    assert {h["subsystem"] for h in result} == {"wan", "lan"}


@respx.mock
async def test_real_get_wan_status_extracts_wan(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/stat/health").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {"subsystem": "lan", "status": "ok"},
                    {"subsystem": "wan", "status": "ok", "wan_ip": "1.2.3.4"},
                ]
            },
        )
    )
    result = await _call(real_server, "get_wan_status")
    assert result["subsystem"] == "wan"
    assert result["wan_ip"] == "1.2.3.4"


@respx.mock
async def test_real_get_wan_status_unknown_when_missing(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/stat/health").mock(
        return_value=httpx.Response(200, json={"data": [{"subsystem": "lan", "status": "ok"}]})
    )
    result = await _call(real_server, "get_wan_status")
    assert result["status"] == "unknown"


@respx.mock
async def test_real_trigger_speedtest(real_server: FastMCP) -> None:
    import json as _json

    captured: dict = {}

    def capture(request: httpx.Request) -> httpx.Response:
        captured["body"] = _json.loads(request.content)
        return httpx.Response(200, json={"data": [{"started": True}]})

    respx.post(f"{BASE}/cmd/devmgr").mock(side_effect=capture)
    result = await _call(real_server, "trigger_speedtest")
    assert captured["body"]["cmd"] == "speedtest"
    assert result["started"] is True


@respx.mock
async def test_real_get_speedtest_results(real_server: FastMCP) -> None:
    """Verified against UCG-Fiber fw 5.1.12.33296: the legacy
    ``GET /stat/report/archive.speedtest?_limit=...`` form returns sparse
    records that only carry ``_id``/``oid``/``o``. The real call uses
    ``POST`` with an ``attrs`` projection and the controller returns
    ``xput_upload`` (not the older ``xput_up``); the client normalises
    it to ``xput_up`` so callers see the documented field name.
    """
    import json as _json

    captured: dict = {}

    def capture(request: httpx.Request) -> httpx.Response:
        captured["body"] = _json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "_id": "s1",
                        "time": 1779800888000,
                        "xput_upload": 950.0,
                        "xput_download": 2100.0,
                        "latency": 12,
                        "server": {"city": "New York", "provider": "GSL"},
                    },
                    {
                        "_id": "s2",
                        "time": 1779804597000,
                        "xput_upload": 920.0,
                        "xput_download": 2090.0,
                        "latency": 11,
                    },
                ]
            },
        )

    respx.post(f"{BASE}/stat/report/archive.speedtest").mock(side_effect=capture)
    result = await _call(real_server, "get_speedtest_results", {"limit": 3})
    assert len(result) == 2
    # The client must project the attrs list onto the POST body.
    assert "xput_upload" in captured["body"]["attrs"]
    assert captured["body"]["limit"] == 3
    # And it must surface both the canonical and back-compat field names so
    # existing callers (and the documented contract) keep working.
    # Newest first: s2 (later ``time``) leads even though the controller listed
    # s1 first.
    assert [r["_id"] for r in result] == ["s2", "s1"]
    assert result[1]["xput_upload"] == 950.0
    assert result[1]["xput_up"] == 950.0
    assert result[1]["xput_download"] == 2100.0


@respx.mock
async def test_real_get_speedtest_results_sorts_newest_first_and_applies_limit(
    real_server: FastMCP,
) -> None:
    """The controller's order and ``limit`` are not trusted.

    The request body still carries ``limit`` (unchanged), but a controller that
    ignores it, or returns the rows oldest first, must not change what the tool
    reports: newest first, and no more than ``limit`` rows.
    """
    import json as _json

    captured: dict = {}

    def capture(request: httpx.Request) -> httpx.Response:
        captured["body"] = _json.loads(request.content)
        rows = [
            {"_id": f"s{t}", "time": t * 1000, "xput_upload": float(t)} for t in (3, 1, 5, 2, 4)
        ]
        return httpx.Response(200, json={"data": rows})

    respx.post(f"{BASE}/stat/report/archive.speedtest").mock(side_effect=capture)
    result = await _call(real_server, "get_speedtest_results", {"limit": 3})

    assert captured["body"]["limit"] == 3
    assert [r["_id"] for r in result] == ["s5", "s4", "s3"]
    assert all(r["xput_up"] == r["xput_upload"] for r in result)


@respx.mock
async def test_real_and_stub_speedtest_rows_share_the_documented_keys(
    real_server: FastMCP, stub_server: FastMCP
) -> None:
    """A stub row carries every key a real row does, so tests see the real shape."""
    respx.post(f"{BASE}/stat/report/archive.speedtest").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {
                        "_id": "s1",
                        "time": 1779800888000,
                        "xput_upload": 950.0,
                        "xput_download": 2100.0,
                        "latency": 12,
                        "server": {"city": "New York"},
                    }
                ]
            },
        )
    )
    real = (await _call(real_server, "get_speedtest_results", {"limit": 1}))[0]
    stub = (await _call(stub_server, "get_speedtest_results", {"limit": 1}))[0]
    assert set(real) == set(stub)


@respx.mock
async def test_real_list_top_talkers(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/stat/sta").mock(
        return_value=httpx.Response(
            200, json={"data": [{"mac": "aa", "rx_bytes": 100}, {"mac": "bb", "rx_bytes": 50}]}
        )
    )
    result = await _call(real_server, "list_top_talkers", {"limit": 1})
    assert len(result) == 1


@respx.mock
async def test_real_list_top_talkers_ranks_and_projects_the_controllers_rows(
    real_server: FastMCP,
) -> None:
    """The controller returns rows unranked; ranking, limit and shape are ours.

    The stub used to return a tidy ranked shape while the real client sliced
    the first ``limit`` rows as they came, so a quiet client listed first beat
    the real top talker and the stub never showed it. The rows below are
    unsorted, carry a numeric-string counter, a missing counter and an extra
    field the documented shape does not include.
    """
    respx.get(f"{BASE}/stat/sta").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {"mac": "small", "tx_bytes": 1, "rx_bytes": 1, "by_app": [{"app": 1}]},
                    {"mac": "big", "hostname": "nas", "ip": "10.0.0.9", "tx_bytes": "900"},
                    {"mac": "mid", "tx_bytes": 50, "rx_bytes": 60},
                    "not a record",
                ]
            },
        )
    )
    result = await _call(real_server, "list_top_talkers", {"limit": 2})

    assert [r["mac"] for r in result] == ["big", "mid"]
    assert result[0] == {
        "mac": "big",
        "hostname": "nas",
        "ip": "10.0.0.9",
        "tx_bytes": 900,
        "rx_bytes": 0,
        "total_bytes": 900,
    }
    assert set(result[1]) == {"mac", "hostname", "ip", "tx_bytes", "rx_bytes", "total_bytes"}
    assert result[1]["hostname"] is None


@respx.mock
async def test_real_list_top_talkers_reads_the_client_list_not_the_dpi_report(
    real_server: FastMCP,
) -> None:
    """The ranking comes from ``/stat/sta``, where a real console has rows.

    ``/stat/sitedpi`` is a per-application report with no client in it and was
    empty on the probed gateway, so the tool returned ``[]`` live. It is mocked
    here with a decoy row: if the client ever reads it again, the decoy shows
    up. Wired clients report ``wired-*`` counters and may have only an alias.
    """
    respx.get(f"{BASE}/stat/sitedpi").mock(
        return_value=httpx.Response(200, json={"data": [{"mac": "decoy", "tx_bytes": 10**15}]})
    )
    respx.get(f"{BASE}/stat/sta").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {"mac": "wifi", "hostname": "phone", "tx_bytes": 300, "rx_bytes": 200},
                    {
                        "mac": "wired",
                        "name": "NAS",
                        "is_wired": True,
                        "wired-tx_bytes": 4000,
                        "wired-rx_bytes": 5000,
                    },
                ]
            },
        )
    )
    result = await _call(real_server, "list_top_talkers", {"limit": 5})

    assert [r["mac"] for r in result] == ["wired", "wifi"]
    assert result[0] == {
        "mac": "wired",
        "hostname": "NAS",
        "ip": None,
        "tx_bytes": 4000,
        "rx_bytes": 5000,
        "total_bytes": 9000,
    }


@respx.mock
async def test_real_and_stub_top_talkers_share_one_shape(
    real_server: FastMCP, stub_server: FastMCP, stub_state: StubState
) -> None:
    """Fed the same client rows, the real path and the stub answer identically."""
    rows = [dict(c) for c in stub_state.clients]
    respx.get(f"{BASE}/stat/sta").mock(return_value=httpx.Response(200, json={"data": rows}))
    real = await _call(real_server, "list_top_talkers", {"limit": 4})
    stub = await _call(stub_server, "list_top_talkers", {"limit": 4})
    assert real == stub


@respx.mock
async def test_real_list_top_talkers_reports_a_non_json_body_as_an_error(
    real_server: FastMCP,
) -> None:
    respx.get(f"{BASE}/stat/sta").mock(return_value=httpx.Response(200, text="<html>login</html>"))
    result = await _call(real_server, "list_top_talkers", {"limit": 3})
    assert "not JSON" in result["error"]
    assert "login" not in result["error"]


@respx.mock
async def test_real_audit_open_ports(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {
                        "_id": "r1",
                        "ruleset": "WAN_IN",
                        "action": "accept",
                        "enabled": True,
                        "name": "Boilerplate",
                        "state_established": True,
                        "state_related": True,
                    },
                    {
                        "_id": "r2",
                        "ruleset": "WAN_IN",
                        "action": "accept",
                        "enabled": True,
                        "name": "Open SSH",
                    },
                ]
            },
        )
    )
    respx.get(f"{BASE}/rest/portforward").mock(
        return_value=httpx.Response(
            200,
            json={"data": [{"_id": "pf1", "enabled": True, "name": "HTTPS to NAS"}]},
        )
    )
    respx.get(f"{V2}/firewall-policies").mock(return_value=httpx.Response(200, json=[]))
    respx.get(f"{V2}/firewall/zone").mock(return_value=httpx.Response(200, json=[]))
    result = await _call(real_server, "audit_open_ports")
    assert len(result["port_forwards"]) == 1
    names = [r["name"] for r in result["wan_accept_rules"]]
    assert names == ["Open SSH"]
    assert result["firewall_model"] == "legacy"


V2 = BASE.replace("/api/s/default", "/v2/api/site/default")

_ZONES = [
    {"_id": "z-lan", "name": "LAN", "zone_key": "lan", "default_zone": True},
    {"_id": "z-wan", "name": "WAN", "zone_key": "wan", "default_zone": True},
]


@respx.mock
async def test_real_audit_open_ports_zone_based_site(real_server: FastMCP) -> None:
    """Issue #112 as reported: legacy rulesets empty, policy lives in v2.

    Policy shapes mirror captured controller data: the return-traffic
    boilerplate is ``predefined`` AND ``RESPOND_ONLY``; the zone matrix's
    "Allow All Traffic" is ``predefined`` with ``connection_state_type ALL``.
    Only the first is boilerplate. The second, sourced from the WAN zone, is
    the worst thing this audit can find and must never be filtered as
    "predefined, ignore".
    """
    respx.get(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(f"{BASE}/rest/portforward").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(f"{V2}/firewall/zone").mock(return_value=httpx.Response(200, json=_ZONES))
    respx.get(f"{V2}/firewall-policies").mock(
        return_value=httpx.Response(
            200,
            json=[
                _policy(
                    "Allow Return Traffic",
                    src="z-wan",
                    dst="z-lan",
                    predefined=True,
                    connection_state_type="RESPOND_ONLY",
                ),
                _policy("Allow All Traffic", src="z-wan", dst="z-lan", predefined=True),
                _policy("Open SSH", src="z-wan", dst="z-lan"),
                _policy("Block IoT", src="z-lan", dst="z-wan", action="BLOCK"),
            ],
        )
    )
    result = await _call(real_server, "audit_open_ports")
    assert result["wan_accept_rules"] == []
    flagged = {p["name"]: p for p in result["wan_accept_policies"]}
    assert set(flagged) == {"Allow All Traffic", "Open SSH"}
    assert flagged["Allow All Traffic"]["predefined"] is True
    assert result["firewall_model"] == "zone-based"
    assert result["return_traffic_policies_excluded"] == 1
    assert "2 WAN allow policy(ies)" in result["summary"]


@respx.mock
async def test_real_audit_open_ports_resolves_external_zone_by_name(real_server: FastMCP) -> None:
    """UniFi's default name for the internet-facing zone is "External"; a
    record with no ``zone_key`` must still classify by that name."""
    respx.get(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(f"{BASE}/rest/portforward").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(f"{V2}/firewall/zone").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"_id": "z-int", "name": "Internal", "default_zone": True},
                {"_id": "z-ext", "name": "External", "default_zone": True},
            ],
        )
    )
    respx.get(f"{V2}/firewall-policies").mock(
        return_value=httpx.Response(
            200,
            json=[_policy("Allow All Traffic", src="z-ext", dst="z-int", predefined=True)],
        )
    )
    result = await _call(real_server, "audit_open_ports")
    assert result["wan_zone_resolved"] is True
    assert [p["name"] for p in result["wan_accept_policies"]] == ["Allow All Traffic"]
    assert result["wan_accept_policies"][0]["source_zone"] == "External"


@respx.mock
async def test_real_audit_open_ports_tags_port_forward_mirror_policies(
    real_server: FastMCP,
) -> None:
    """Issue #112 field report, item 3: a port forward is one exposure, not two.

    Shapes come from a redacted UDM-SE readback attached to #112 (UniFi OS
    5.1.31 / Network 10.6.97): the controller mirrors each port forward into a
    ``predefined`` External-to-Internal policy carrying
    ``origin_type: port_forward`` and ``origin_id`` = the forward's ``_id``.
    Those are the same hole the ``port_forwards`` half already reports.
    """
    respx.get(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(f"{BASE}/rest/portforward").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [{"_id": "pf-xbox", "name": "Xbox", "enabled": True, "dst_port": "3074"}]
            },
        )
    )
    respx.get(f"{V2}/firewall/zone").mock(return_value=httpx.Response(200, json=_ZONES))
    respx.get(f"{V2}/firewall-policies").mock(
        return_value=httpx.Response(
            200,
            json=[
                _policy(
                    "Allow Port Forward Xbox TCP",
                    src="z-wan",
                    dst="z-lan",
                    predefined=True,
                    origin_type="port_forward",
                    origin_id="pf-xbox",
                ),
                _policy("Open SSH", src="z-wan", dst="z-lan"),
            ],
        )
    )
    result = await _call(real_server, "audit_open_ports")
    flagged = {p["name"]: p for p in result["wan_accept_policies"]}
    # Tagged, not dropped: the operator can still see the policy exists.
    assert set(flagged) == {"Allow Port Forward Xbox TCP", "Open SSH"}
    assert flagged["Allow Port Forward Xbox TCP"]["duplicates_port_forward"] is True
    assert flagged["Open SSH"]["duplicates_port_forward"] is False
    assert result["port_forward_mirror_policies"] == 1
    assert "1 active port forward(s)" in result["summary"]
    assert "2 WAN allow policy(ies) (1 mirroring a listed port forward)" in result["summary"]


@respx.mock
async def test_real_audit_open_ports_keeps_orphan_port_forward_policy(
    real_server: FastMCP,
) -> None:
    """A ``port_forward`` policy matching no listed forward is NOT a duplicate.

    This is the fail-safe on the dedupe. The forward here is disabled, so it
    never reaches the ``port_forwards`` half, but its policy is still enabled
    and still admits WAN traffic. Tagging it as a duplicate of something the
    report does not contain would hide the one case worth surfacing, which is
    the mistake #140 already had to undo for ``predefined``.
    """
    respx.get(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(f"{BASE}/rest/portforward").mock(
        return_value=httpx.Response(
            200,
            json={"data": [{"_id": "pf-old", "name": "Old", "enabled": False}]},
        )
    )
    respx.get(f"{V2}/firewall/zone").mock(return_value=httpx.Response(200, json=_ZONES))
    respx.get(f"{V2}/firewall-policies").mock(
        return_value=httpx.Response(
            200,
            json=[
                _policy(
                    "Allow Port Forward Old",
                    src="z-wan",
                    dst="z-lan",
                    predefined=True,
                    origin_type="port_forward",
                    origin_id="pf-old",
                ),
            ],
        )
    )
    result = await _call(real_server, "audit_open_ports")
    assert result["port_forwards"] == []
    assert [p["name"] for p in result["wan_accept_policies"]] == ["Allow Port Forward Old"]
    assert result["wan_accept_policies"][0]["duplicates_port_forward"] is False
    assert result["port_forward_mirror_policies"] == 0
    assert "mirroring a listed port forward" not in result["summary"]


#: One Plex forward and its mirror policy as Network 11.1.61 returns them
#: (read live 2026-12-24, ids and address replaced). ``origin_id`` matches no
#: field of the forward: issue #327.
_N11_FORWARD: dict[str, object] = {
    "_id": "d3bd54f5-0000-4000-8000-000000000001",
    "name": "Plex",
    "enabled": True,
    "src": "any",
    "dst_port": "32400",
    "fwd": "192.0.2.20",
    "fwd_port": "32400",
    "proto": "tcp",
    "src_limiting_enabled": False,
}


def _n11_mirror(**overrides: object) -> dict[str, object]:
    policy = _policy(
        "Allow Port Forward Plex",
        src="z-wan",
        dst="z-lan",
        predefined=True,
        origin_type="port_forward",
        origin_id="0d478cb8-0000-4000-8000-000000000002",
    )
    policy["protocol"] = "tcp"
    policy["destination"] = {
        "zone_id": "z-lan",
        "ips": ["192.0.2.20"],
        "match_opposite_ips": False,
        "match_opposite_ports": False,
        "matching_target": "IP",
        "matching_target_type": "SPECIFIC",
        "port": "32400",
        "port_matching_type": "SPECIFIC",
    }
    return {**policy, **overrides}


def _n11_destination(**overrides: object) -> dict[str, object]:
    destination = _n11_mirror()["destination"]
    assert isinstance(destination, dict)
    return {**destination, **overrides}


_DISABLED_TWIN = {**_N11_FORWARD, "_id": "pf-off", "name": "Old", "enabled": False}
_LIMITED = {**_N11_FORWARD, "src": "198.51.100.7", "src_limiting_enabled": True}
_LIMITED_SOURCE = {"zone_id": "z-wan", "matching_target": "IP", "ips": ["198.51.100.7"]}


@pytest.mark.parametrize(
    ("forwards", "policy", "duplicate"),
    [
        pytest.param([_N11_FORWARD], _n11_mirror(), True, id="live-shape"),
        pytest.param(
            [{**_N11_FORWARD, "proto": "tcp_udp"}], _n11_mirror(), True, id="one-of-two-protocols"
        ),
        pytest.param(
            [{**_N11_FORWARD, "dst_port": "443"}], _n11_mirror(), True, id="translated-port"
        ),
        pytest.param(
            [_LIMITED], _n11_mirror(source=_LIMITED_SOURCE), True, id="same-limited-source"
        ),
        pytest.param([_LIMITED], _n11_mirror(), False, id="policy-wider-than-limited-forward"),
        pytest.param(
            [{**_N11_FORWARD, "src_limiting_enabled": True}],
            _n11_mirror(),
            False,
            id="limited-by-something-not-shown",
        ),
        pytest.param([_N11_FORWARD], _n11_mirror(protocol="tcp_udp"), False, id="more-protocols"),
        pytest.param([_N11_FORWARD], _n11_mirror(protocol="all"), False, id="any-protocol"),
        pytest.param(
            [_N11_FORWARD],
            _n11_mirror(destination=_n11_destination(port="22")),
            False,
            id="other-port",
        ),
        pytest.param(
            [_N11_FORWARD],
            _n11_mirror(destination=_n11_destination(ips=["192.0.2.21"])),
            False,
            id="other-host",
        ),
        pytest.param(
            [_N11_FORWARD],
            _n11_mirror(destination=_n11_destination(match_opposite_ports=True)),
            False,
            id="every-other-port",
        ),
        pytest.param([_DISABLED_TWIN], _n11_mirror(), False, id="forward-disabled"),
        pytest.param([_N11_FORWARD, _DISABLED_TWIN], _n11_mirror(), False, id="owner-unknowable"),
        pytest.param([_N11_FORWARD], _n11_mirror(origin_type=None), False, id="not-from-a-forward"),
        pytest.param([_N11_FORWARD], _n11_mirror(predefined=False), False, id="operator-policy"),
    ],
)
@respx.mock
async def test_real_audit_open_ports_matches_network_11_mirrors(
    real_server: FastMCP,
    forwards: list[dict[str, object]],
    policy: dict[str, object],
    duplicate: bool,
) -> None:
    """Issue #327: with no usable ``origin_id``, match a mirror by what it opens."""
    respx.get(f"{BASE}/rest/firewallrule").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(f"{BASE}/rest/portforward").mock(
        return_value=httpx.Response(200, json={"data": forwards})
    )
    respx.get(f"{V2}/firewall/zone").mock(return_value=httpx.Response(200, json=_ZONES))
    respx.get(f"{V2}/firewall-policies").mock(return_value=httpx.Response(200, json=[policy]))
    result = await _call(real_server, "audit_open_ports")
    (reported,) = result["wan_accept_policies"]
    assert reported["duplicates_port_forward"] is duplicate
    assert result["port_forward_mirror_policies"] == int(duplicate)


@respx.mock
async def test_real_audit_open_ports_carries_v2_failure(real_server: FastMCP) -> None:
    """A failed zone-based read is reported, never turned into a clean WAN."""
    respx.get(f"{BASE}/rest/firewallrule").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [{"_id": "r2", "ruleset": "WAN_IN", "action": "accept", "name": "Open SSH"}]
            },
        )
    )
    respx.get(f"{BASE}/rest/portforward").mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(f"{V2}/firewall-policies").mock(return_value=httpx.Response(500, text="boom"))
    result = await _call(real_server, "audit_open_ports")
    assert "error" not in result
    assert [r["name"] for r in result["wan_accept_rules"]] == ["Open SSH"]
    assert "500" in result["firewall_policies_error"]
    assert "FAILED" in result["summary"]


@respx.mock
async def test_real_get_site_health_handles_500(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/stat/health").mock(return_value=httpx.Response(500))
    result = await _call(real_server, "get_site_health")
    assert "error" in result


# ---------------------------------------------------------------------------
# Tool descriptions state current behaviour
# ---------------------------------------------------------------------------


async def test_list_events_description_does_not_claim_10_5_or_10_6_unsupported(
    stub_server: FastMCP,
) -> None:
    """0.30.0 moved events to the v2 log; the text must not say 10.5/10.6 fail."""
    tool = await stub_server.get_tool("list_events")
    description = tool.description or ""
    assert "10.5" not in description
    assert "10.6" not in description
