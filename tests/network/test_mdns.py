"""Tests for ``mcp_unifi.modules.network.mdns``.

The stub's ``mdns`` record copies the live UCG-Fiber shape (Network 11.0.99,
probed 2026-12-05): mode ``auto``, 24 predefined codes, no custom services.
The stub's ``set_setting`` merges top-level keys exactly as the controller
does, so a ``custom_services`` list in the body replaces the stored one. That
is what makes the merge tests below meaningful.
"""

from __future__ import annotations

import httpx
import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients.stubs import STUB_MDNS_PREDEFINED_CODES, StubState
from mcp_unifi.modules.network.mdns import plan_services, service_key
from tests.network.conftest import BASE, _call

KEY = "mdns"
V2 = "https://gateway.test:443/proxy/network/v2/api/site/default"
EXISTING = {"name": "homeassistant", "address": "_home-assistant._tcp.local"}


def _seed_custom(stub_state: StubState) -> None:
    stub_state.set_setting(KEY, {"mode": "custom", "custom_services": [dict(EXISTING)]})


def _stored_addresses(stub_state: StubState) -> list[str]:
    return [c["address"] for c in stub_state.get_setting(KEY)["custom_services"]]


# --- get_mdns_settings -------------------------------------------------------


async def test_get_reports_mode_services_and_networks(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "get_mdns_settings")
    assert result["mode"] == "auto"
    assert result["custom_services_in_effect"] is False
    assert result["predefined_services"] == list(STUB_MDNS_PREDEFINED_CODES)
    assert result["custom_services"] == []
    nets = result["networks"]
    assert nets["global_config"] == {"enabled_for": "none", "enabled_for_network_ids": []}
    assert nets["setting_mirror"]["enabled_for"] == "none"
    assert nets["per_network_flags"], "LANs must be listed"


async def test_get_flags_disagreeing_sources(stub_server: FastMCP, stub_state: StubState) -> None:
    """Network 11.0.99 says 'none' in v2 while a LAN's flag is on: say so."""
    stub_state.networks[0]["mdns_enabled"] = True
    result = await _call(stub_server, "get_mdns_settings")
    assert result["networks"]["sources_agree"] is False
    assert "dns-sd" in result["networks"]["note"]


async def test_get_sources_agree_when_all_off(stub_server: FastMCP, stub_state: StubState) -> None:
    for net in stub_state.networks:
        net["mdns_enabled"] = False
    result = await _call(stub_server, "get_mdns_settings")
    assert result["networks"]["sources_agree"] is True
    assert "note" not in result["networks"]


# --- set_mdns_services: the merge (failure mode 1) ----------------------------


async def test_add_keeps_every_existing_custom_and_predefined_service(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """The guard against replace-instead-of-merge.

    The controller replaces the whole ``custom_services`` list with what the
    body carries. A write that sends only the new entry would drop Home
    Assistant here, and AirPlay, Chromecast and the printers on a real site.
    """
    _seed_custom(stub_state)
    preview = await _call(
        stub_server, "set_mdns_services", {"add": ["_vcrx._tcp"], "dry_run": False}
    )
    result = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    assert result["verified"] is True
    assert _stored_addresses(stub_state) == [EXISTING["address"], "_vcrx._tcp.local"]
    stored_codes = [p["code"] for p in stub_state.get_setting(KEY)["predefined_services"]]
    assert stored_codes == list(STUB_MDNS_PREDEFINED_CODES)


def test_plan_carries_existing_entries_into_the_body() -> None:
    current = {"mode": "custom", "custom_services": [dict(EXISTING)], "predefined_services": []}
    patch, problem = plan_services(current, ["_vcrx._tcp"], [], False)
    assert problem is None
    assert patch == {"custom_services": [EXISTING, {"name": "vcrx", "address": "_vcrx._tcp.local"}]}


async def test_remove_keeps_the_others(stub_server: FastMCP, stub_state: StubState) -> None:
    stub_state.set_setting(
        KEY,
        {
            "mode": "custom",
            "custom_services": [dict(EXISTING), {"name": "vcrx", "address": "_vcrx._tcp.local"}],
        },
    )
    preview = await _call(
        stub_server, "set_mdns_services", {"remove": ["_vcrx._tcp"], "dry_run": False}
    )
    await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    assert _stored_addresses(stub_state) == [EXISTING["address"]]


async def test_remove_of_an_unlisted_service_is_refused(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _seed_custom(stub_state)
    result = await _call(stub_server, "set_mdns_services", {"remove": ["_nope._tcp"]})
    assert "Not in the custom service list" in result["error"]
    assert _stored_addresses(stub_state) == [EXISTING["address"]]


async def test_adding_a_listed_service_changes_nothing(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _seed_custom(stub_state)
    result = await _call(stub_server, "set_mdns_services", {"add": ["_home-assistant._tcp.local"]})
    assert result["patch"] == {}
    assert result["summary"].startswith("No change")


# --- the stale confirm (failure mode 2) ---------------------------------------


async def test_confirm_keeps_a_service_added_after_the_preview(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _seed_custom(stub_state)
    preview = await _call(
        stub_server, "set_mdns_services", {"add": ["_vcrx._tcp"], "dry_run": False}
    )
    # Someone adds a service while the token is outstanding.
    stub_state.set_setting(
        KEY,
        {"custom_services": [dict(EXISTING), {"name": "x", "address": "_x._udp.local"}]},
    )
    await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    assert _stored_addresses(stub_state) == [
        EXISTING["address"],
        "_x._udp.local",
        "_vcrx._tcp.local",
    ]


# --- modes (failure mode 3) ---------------------------------------------------


async def test_auto_mode_add_needs_an_explicit_switch(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    result = await _call(
        stub_server, "set_mdns_services", {"add": ["_vcrx._tcp"], "dry_run": False}
    )
    assert "switch_to_custom=True" in result["error"]
    assert stub_state.get_setting(KEY)["mode"] == "auto"


async def test_switch_to_custom_keeps_all_predefined_services(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    dry = await _call(
        stub_server, "set_mdns_services", {"add": ["_vcrx._tcp"], "switch_to_custom": True}
    )
    assert dry["dry_run"] is True
    assert dry["before"]["mode"] == "auto"
    assert dry["after"]["mode"] == "custom"
    assert dry["after"]["predefined_services"] == list(STUB_MDNS_PREDEFINED_CODES)
    assert dry["after"]["custom_services"] == [{"name": "vcrx", "address": "_vcrx._tcp.local"}]
    assert stub_state.get_setting(KEY)["mode"] == "auto", "dry run must not write"

    preview = await _call(
        stub_server,
        "set_mdns_services",
        {"add": ["_vcrx._tcp"], "switch_to_custom": True, "dry_run": False},
    )
    result = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    stored = stub_state.get_setting(KEY)
    assert result["verified"] is True
    assert stored["mode"] == "custom"
    assert [p["code"] for p in stored["predefined_services"]] == list(STUB_MDNS_PREDEFINED_CODES)


@pytest.mark.parametrize("mode", ["all", "bridge", ""])
async def test_all_and_unknown_modes_are_refused(
    stub_server: FastMCP, stub_state: StubState, mode: str
) -> None:
    stub_state.set_setting(KEY, {"mode": mode})
    result = await _call(
        stub_server,
        "set_mdns_services",
        {"add": ["_vcrx._tcp"], "switch_to_custom": True, "dry_run": False},
    )
    assert "Nothing was written" in result["error"]
    assert stub_state.get_setting(KEY)["mode"] == mode


async def test_dry_run_is_the_default(stub_server: FastMCP, stub_state: StubState) -> None:
    result = await _call(
        stub_server, "set_mdns_services", {"add": ["_vcrx._tcp"], "switch_to_custom": True}
    )
    assert result["dry_run"] is True
    assert "token" not in result
    assert stub_state.get_setting(KEY)["custom_services"] == []


# --- "ok" and ignored (failure mode 4) ----------------------------------------


async def test_a_write_the_controller_ignores_is_an_error(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_custom(stub_state)
    preview = await _call(
        stub_server, "set_mdns_services", {"add": ["_vcrx._tcp"], "dry_run": False}
    )
    monkeypatch.setattr(stub_state, "set_setting", lambda key, patch: stub_state.get_setting(key))
    result = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    assert "does not match" in result["error"]


# --- input validation ----------------------------------------------------------


@pytest.mark.parametrize(
    "bad", ["vcrx", "_vcrx", "_vcrx._sctp", "_vcrx._tcp.example.com", "_._tcp"]
)
async def test_rejects_a_malformed_service_type(stub_server: FastMCP, bad: str) -> None:
    result = await _call(stub_server, "set_mdns_services", {"add": [bad]})
    assert "Not a service type" in result["error"]


async def test_rejects_an_empty_request(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "set_mdns_services", {})
    assert "No changes requested" in result["error"]


async def test_rejects_add_and_remove_of_the_same_service(stub_server: FastMCP) -> None:
    result = await _call(
        stub_server, "set_mdns_services", {"add": ["_vcrx._tcp"], "remove": ["_vcrx._tcp.local"]}
    )
    assert "both add and remove" in result["error"]


def test_service_key_ignores_case_and_local_suffix() -> None:
    assert service_key("_VCRX._tcp.local.") == service_key("_vcrx._tcp") == "_vcrx._tcp"


# --- descriptions (FastMCP drops everything after Args:) -----------------------


async def test_descriptions_carry_the_return_shape(stub_server: FastMCP) -> None:
    tools = {t.name: t for t in await stub_server.list_tools()}
    assert "custom_services_in_effect" in (tools["get_mdns_settings"].description or "")
    set_desc = tools["set_mdns_services"].description or ""
    assert "switch_to_custom" in set_desc and "verified" in set_desc


# --- real client ------------------------------------------------------------------


@respx.mock
async def test_real_get_reads_the_setting_and_the_v2_config(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/rest/setting/mdns").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {
                        "key": "mdns",
                        "mode": "custom",
                        "enabled_for": "some",
                        "enabled_for_network_ids": ["n1"],
                        "predefined_services": [{"code": "printers"}],
                        "custom_services": [{"name": "vcrx", "address": "_vcrx._tcp.local"}],
                    }
                ]
            },
        )
    )
    respx.get(f"{V2}/global/config/network").mock(
        return_value=httpx.Response(
            200, json={"mdns_enabled_for": "some", "mdns_enabled_for_network_ids": ["n1"]}
        )
    )
    respx.get(f"{BASE}/rest/networkconf").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [{"_id": "n1", "name": "LAN", "purpose": "corporate", "mdns_enabled": True}]
            },
        )
    )
    result = await _call(real_server, "get_mdns_settings")
    assert result["custom_services_in_effect"] is True
    assert result["custom_services"] == [{"name": "vcrx", "address": "_vcrx._tcp.local"}]
    assert result["networks"]["sources_agree"] is True


@respx.mock
async def test_real_get_survives_a_controller_without_the_v2_config(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/rest/setting/mdns").mock(
        return_value=httpx.Response(200, json={"data": [{"key": "mdns", "mode": "auto"}]})
    )
    respx.get(f"{V2}/global/config/network").mock(return_value=httpx.Response(404))
    respx.get(f"{BASE}/rest/networkconf").mock(return_value=httpx.Response(200, json={"data": []}))
    result = await _call(real_server, "get_mdns_settings")
    assert result["networks"]["global_config"] is None


@respx.mock
async def test_real_get_reports_a_failed_v2_read_without_failing(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/rest/setting/mdns").mock(
        return_value=httpx.Response(
            200, json={"data": [{"key": "mdns", "mode": "auto", "enabled_for": "none"}]}
        )
    )
    respx.get(f"{V2}/global/config/network").mock(return_value=httpx.Response(500))
    respx.get(f"{BASE}/rest/networkconf").mock(return_value=httpx.Response(200, json={"data": []}))
    result = await _call(real_server, "get_mdns_settings")
    assert "error" not in result
    assert "read_error" in result["networks"]["global_config"]
    assert result["mode"] == "auto"


# --- Codex review fixes (PR #295) ---------------------------------------------


async def test_confirm_refuses_a_mode_change_the_preview_did_not_show(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """Previewed in custom mode (no switch shown); flipped to auto before confirm."""
    _seed_custom(stub_state)
    preview = await _call(
        stub_server,
        "set_mdns_services",
        {"add": ["_vcrx._tcp"], "switch_to_custom": True, "dry_run": False},
    )
    assert "mode" not in preview["resource"]["patch"]
    stub_state.set_setting(KEY, {"mode": "auto"})
    result = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    assert "mode changed since the preview" in result["error"]
    assert stub_state.get_setting(KEY)["mode"] == "auto"
    assert _stored_addresses(stub_state) == [EXISTING["address"]]


async def test_overlapping_confirms_keep_both_edits(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the per-controller lock, both read [] and the last write wins."""
    import asyncio

    from mcp_unifi.backends import StubBackend

    stub_state.set_setting(KEY, {"mode": "custom"})
    original = StubBackend.get_setting

    async def slow_get(self: StubBackend, key: str) -> dict:
        await asyncio.sleep(0.01)
        return await original(self, key)

    first = await _call(stub_server, "set_mdns_services", {"add": ["_a._tcp"], "dry_run": False})
    second = await _call(stub_server, "set_mdns_services", {"add": ["_b._tcp"], "dry_run": False})
    monkeypatch.setattr(StubBackend, "get_setting", slow_get)
    results = await asyncio.gather(
        _call(stub_server, "confirm_destructive_action", {"token": first["token"]}),
        _call(stub_server, "confirm_destructive_action", {"token": second["token"]}),
    )
    assert all(r.get("verified") for r in results), results
    assert sorted(_stored_addresses(stub_state)) == ["_a._tcp.local", "_b._tcp.local"]


async def test_agreement_is_unknown_without_coverage_data(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    for net in stub_state.networks:
        net.pop("mdns_enabled", None)
    stub_state.global_network_config = {}
    stub_state.settings[KEY].pop("enabled_for", None)
    result = await _call(stub_server, "get_mdns_settings")
    assert result["networks"]["sources_agree"] is None
    assert "cannot be compared" in result["networks"]["note"]


async def test_overlapping_confirms_through_an_alias_share_the_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex round 2: "default" and the controller's own name took different
    locks, so a confirm through each could still drop the other's edit."""
    import asyncio

    from mcp_unifi.backends import StubBackend
    from mcp_unifi.config import ControllerConfig, Settings
    from mcp_unifi.server import build_server

    server = build_server(
        Settings(
            stub_mode=True,
            log_format="text",
            auth_required=False,
            controllers=[ControllerConfig(name="lab", host="stub", api_key="k")],
        )
    )
    seed = await _call(
        server,
        "set_mdns_services",
        {"add": ["_seed._tcp"], "switch_to_custom": True, "dry_run": False, "controller": "lab"},
    )
    await _call(server, "confirm_destructive_action", {"token": seed["token"]})

    first = await _call(server, "set_mdns_services", {"add": ["_a._tcp"], "dry_run": False})
    second = await _call(
        server, "set_mdns_services", {"add": ["_b._tcp"], "dry_run": False, "controller": "lab"}
    )
    original = StubBackend.get_setting

    async def slow_get(self: StubBackend, key: str) -> dict:
        await asyncio.sleep(0.01)
        return await original(self, key)

    monkeypatch.setattr(StubBackend, "get_setting", slow_get)
    results = await asyncio.gather(
        _call(server, "confirm_destructive_action", {"token": first["token"]}),
        _call(server, "confirm_destructive_action", {"token": second["token"]}),
    )
    # Unserialized, one confirm reads the list before the other's write lands
    # and its read-back fails; both must verify.
    assert all(r.get("verified") for r in results), results
    final = await _call(server, "get_mdns_settings", {"controller": "lab"})
    assert sorted(c["address"] for c in final["custom_services"]) == [
        "_a._tcp.local",
        "_b._tcp.local",
        "_seed._tcp.local",
    ]


async def test_v2_and_mirror_disagreeing_is_reported_without_lan_flags(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """Codex round 2: missing LAN flags hid a v2-vs-mirror conflict as 'unknown'."""
    for net in stub_state.networks:
        net.pop("mdns_enabled", None)
    stub_state.global_network_config = {
        "mdns_enabled_for": "all",
        "mdns_enabled_for_network_ids": [],
    }
    result = await _call(stub_server, "get_mdns_settings")
    assert result["networks"]["sources_agree"] is False


async def test_some_without_network_ids_is_not_a_report_of_none(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """Codex round 3: a missing id list was read as 'no networks' and agreed with 'none'."""
    for net in stub_state.networks:
        net.pop("mdns_enabled", None)
    stub_state.global_network_config = {"mdns_enabled_for": "some"}
    result = await _call(stub_server, "get_mdns_settings")
    assert result["networks"]["sources_agree"] is None


def test_write_lock_is_released_with_its_backend() -> None:
    """Codex round 3: locks keyed by id() outlived their backend."""
    import gc

    from mcp_unifi.modules.network import mdns

    class FakeBackend:
        pass

    backend = FakeBackend()
    lock = mdns._write_lock(backend)
    assert mdns._write_lock(backend) is lock
    del backend
    gc.collect()
    assert all(not isinstance(k, FakeBackend) for k in mdns._WRITE_LOCKS)


# --- Opus review notes (PR #295) ----------------------------------------------


async def test_switch_is_refused_when_no_predefined_services_are_listed(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """Custom mode forwards only what is listed: an empty predefined list would stop AirPlay."""
    stub_state.settings[KEY]["predefined_services"] = []
    result = await _call(
        stub_server, "set_mdns_services", {"add": ["_vcrx._tcp"], "switch_to_custom": True}
    )
    assert "lists no predefined services" in result["error"]
    assert stub_state.get_setting(KEY)["mode"] == "auto"


async def test_read_back_catches_an_ignored_mode_switch(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    preview = await _call(
        stub_server,
        "set_mdns_services",
        {"add": ["_vcrx._tcp"], "switch_to_custom": True, "dry_run": False},
    )
    original = stub_state.set_setting

    def keep_auto(key: str, patch: dict) -> dict:
        return original(key, {k: v for k, v in patch.items() if k != "mode"})

    monkeypatch.setattr(stub_state, "set_setting", keep_auto)
    result = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    assert "mode is 'auto', intended 'custom'" in result["error"]


async def test_read_back_catches_a_dropped_predefined_service(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    preview = await _call(
        stub_server,
        "set_mdns_services",
        {"add": ["_vcrx._tcp"], "switch_to_custom": True, "dry_run": False},
    )
    original = stub_state.set_setting

    def drop_airplay(key: str, patch: dict) -> dict:
        stored = original(key, patch)
        stub_state.settings[key]["predefined_services"] = [
            p for p in stored["predefined_services"] if p["code"] != "apple_airPlay"
        ]
        return stub_state.get_setting(key)

    monkeypatch.setattr(stub_state, "set_setting", drop_airplay)
    result = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    assert "apple_airPlay" in result["error"]


async def test_remove_only_never_switches_mode_and_says_it_has_no_effect(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    stub_state.set_setting(KEY, {"custom_services": [dict(EXISTING)]})
    result = await _call(
        stub_server,
        "set_mdns_services",
        {"remove": ["_home-assistant._tcp"], "switch_to_custom": True},
    )
    assert "mode" not in result["patch"]
    assert "no effect on forwarding" in result["summary"]


def test_read_back_tolerates_dedup_and_bare_string_codes() -> None:
    from mcp_unifi.modules.network.mdns import _verify

    intended = {
        "mode": "custom",
        "custom_services": [{"address": "_v._tcp.local"}, {"address": "_v._tcp.local"}],
        "predefined_services": [{"code": "printers"}],
    }
    stored = {
        "mode": "custom",
        "custom_services": [{"address": "_v._tcp.local", "_id": "x"}],
        "predefined_services": ["printers"],
    }
    assert _verify(stored, intended) == []
