"""Backend protocol unifying stub and real UniFi controllers.

Tools call methods on a ``Backend`` instance instead of branching on
``settings.stub_mode``. ``StubBackend`` wraps an in-memory ``StubState`` and
``RealBackend`` wraps the async ``UniFiClient``. Both expose the same async
surface so tool bodies have one path.

This is the seam the dispatcher uses to route tool calls to the right
controller (single-site or multi-site), and the seam Step 4 will use to wrap
audit + dry-run uniformly.
"""

from __future__ import annotations

import asyncio
import time
import weakref
from typing import Any, Protocol, runtime_checkable

from mcp_unifi.clients.access import AccessClient
from mcp_unifi.clients.access_stubs import AccessStubState
from mcp_unifi.clients.errors import mark_accepted_but_unread
from mcp_unifi.clients.integration import IntegrationWrites, WriteApi, ZoneFirewallState
from mcp_unifi.clients.mac import normalize_mac, same_mac
from mcp_unifi.clients.protect import ProtectClient
from mcp_unifi.clients.protect_stubs import ProtectStubState
from mcp_unifi.clients.stats_shape import (
    GATEWAY_TYPES,
    shape_client_stats,
    shape_device_stats,
    shape_gateway_stats,
    shape_session,
    shape_system_info,
)
from mcp_unifi.clients.stubs import StubState
from mcp_unifi.clients.system_log import (
    client_matcher,
    detection_from_alert,
    detection_from_flow,
    finish_detections,
)
from mcp_unifi.clients.unifi import UniFiClient, UniFiError
from mcp_unifi.clients.zone_firewall_stubs import v1_network_id as stub_v1_network_id
from mcp_unifi.models import UniFiRecord

#: One lock per controller around a read, edit and write-back of a whole list
#: or record. Two calls in this process would otherwise read the same list and
#: the second write would drop the first one's edit (Codex review, PR #295).
#: Keyed by the backend object, not the controller name, so "default" and the
#: controller's own name share one lock (Codex review round 2).
#: Weak keys: a lock lives exactly as long as its backend, so a rebuilt server
#: never inherits a lock bound to an old event loop (Codex review round 3).
#: It cannot see an edit made in the UniFi UI at the same moment.
_WRITE_LOCKS: weakref.WeakKeyDictionary[object, asyncio.Lock] = weakref.WeakKeyDictionary()


def write_lock(backend: object) -> asyncio.Lock:
    """The lock for ``backend``. Not reentrant: never take it twice in one call."""
    lock = _WRITE_LOCKS.get(backend)
    if lock is None:
        lock = _WRITE_LOCKS[backend] = asyncio.Lock()
    return lock


@runtime_checkable
class Backend(Protocol):
    """Async surface every tool calls into.

    Implementations: :class:`StubBackend` (in-memory) and :class:`RealBackend`
    (HTTP via ``UniFiClient``). Methods mirror the existing tool actions —
    nothing new, nothing renamed.
    """

    # ----- Devices --------------------------------------------------------
    async def list_devices(self) -> list[UniFiRecord]: ...
    async def get_device_by_mac(self, mac: str) -> UniFiRecord | None: ...
    async def update_device(self, device_id: str, patch: dict[str, Any]) -> UniFiRecord | None: ...
    async def restart_device(self, mac: str) -> bool: ...
    async def upgrade_device(self, mac: str) -> bool: ...
    async def locate_device(self, mac: str, on: bool) -> bool: ...
    async def set_port_state(
        self,
        device_mac: str,
        port_idx: int,
        *,
        enable: bool | None,
        poe_mode: str | None,
        portconf_id: str | None,
    ) -> UniFiRecord | None: ...

    # ----- Networks / VLANs -----------------------------------------------
    async def list_networks(self) -> list[UniFiRecord]: ...
    async def create_network(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_network(
        self, network_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None: ...
    async def delete_network(self, network_id: str) -> bool: ...

    # ----- WLANs ----------------------------------------------------------
    async def list_wlans(self) -> list[UniFiRecord]: ...
    async def create_wlan(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_wlan(self, wlan_id: str, patch: dict[str, Any]) -> UniFiRecord | None: ...
    async def delete_wlan(self, wlan_id: str) -> bool: ...

    # ----- Firewall -------------------------------------------------------
    async def list_firewall_rules(self) -> list[UniFiRecord]: ...
    async def create_firewall_rule(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_firewall_rule(
        self, rule_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None: ...
    async def delete_firewall_rule(self, rule_id: str) -> bool: ...

    # ----- Zone-Based Firewall (v2) ---------------------------------------
    async def list_firewall_policies(self) -> list[UniFiRecord]: ...
    async def list_firewall_zones(self) -> list[UniFiRecord]: ...

    # ----- Zone-Based Firewall writes (Integration API v1, ADR 0009) -------
    async def zone_firewall_state(self) -> ZoneFirewallState: ...
    async def v1_network_id(self, network_id: str) -> str | None: ...
    async def list_v1_firewall_zones(self) -> list[UniFiRecord]: ...
    async def list_v1_firewall_policies(self) -> list[UniFiRecord]: ...
    async def get_v1_firewall_policy(self, policy_id: str) -> UniFiRecord | None: ...
    async def create_v1_firewall_policy(self, body: dict[str, Any]) -> UniFiRecord: ...
    async def update_v1_firewall_policy(
        self, policy_id: str, body: dict[str, Any]
    ) -> UniFiRecord: ...
    async def delete_v1_firewall_policy(self, policy_id: str) -> bool: ...

    # ----- Firewall groups ------------------------------------------------
    async def list_firewall_groups(self) -> list[UniFiRecord]: ...
    async def create_firewall_group(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_firewall_group(
        self, group_id: str, payload: dict[str, Any]
    ) -> UniFiRecord | None: ...
    async def delete_firewall_group(self, group_id: str) -> bool: ...

    # ----- Static routes --------------------------------------------------
    async def list_routes(self) -> list[UniFiRecord]: ...
    async def create_route(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_route(self, route_id: str, patch: dict[str, Any]) -> UniFiRecord | None: ...
    async def delete_route(self, route_id: str) -> bool: ...

    # ----- Traffic rules (v2) ---------------------------------------------
    async def list_traffic_rules(self) -> list[UniFiRecord]: ...
    async def create_traffic_rule(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_traffic_rule(
        self, rule_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None: ...

    # ----- Traffic routes (v2) --------------------------------------------
    async def list_traffic_routes(self) -> list[UniFiRecord]: ...
    async def update_traffic_route(
        self, route_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None: ...

    # ----- Content filtering (v2 DNS) -------------------------------------
    async def list_content_filters(self) -> list[UniFiRecord]: ...
    async def update_content_filter(
        self, filter_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None: ...
    async def delete_content_filter(self, filter_id: str) -> bool: ...

    # ----- Dynamic DNS ----------------------------------------------------
    async def list_dynamic_dns(self) -> list[UniFiRecord]: ...
    async def create_dynamic_dns(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_dynamic_dns(
        self, ddns_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None: ...
    async def delete_dynamic_dns(self, ddns_id: str) -> bool: ...

    # ----- Port profiles --------------------------------------------------
    async def list_port_profiles(self) -> list[UniFiRecord]: ...
    async def create_port_profile(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_port_profile(
        self, profile_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None: ...
    async def delete_port_profile(self, profile_id: str) -> bool: ...

    # ----- AP groups (read-only) ------------------------------------------
    async def list_ap_groups(self) -> list[UniFiRecord]: ...

    # ----- Clients --------------------------------------------------------
    async def list_clients(self) -> list[UniFiRecord]: ...
    async def block_client(self, mac: str) -> UniFiRecord | None: ...
    async def unblock_client(self, mac: str) -> UniFiRecord | None: ...
    async def reconnect_client(self, mac: str) -> bool: ...
    async def top_talkers(self, limit: int) -> list[UniFiRecord]: ...

    # ----- DHCP leases (static) -------------------------------------------
    async def list_dhcp_leases(self) -> list[UniFiRecord]: ...
    async def find_user_by_mac(self, mac: str) -> UniFiRecord | None: ...
    async def create_dhcp_lease(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_dhcp_lease(self, user_id: str, payload: dict[str, Any]) -> UniFiRecord: ...
    async def list_user_records(self) -> list[UniFiRecord]: ...
    async def update_user(self, user_id: str, patch: dict[str, Any]) -> UniFiRecord: ...
    async def delete_dhcp_lease(self, lease_id: str) -> bool: ...

    # ----- Port forwarding ------------------------------------------------
    async def list_port_forwards(self) -> list[UniFiRecord]: ...
    async def create_port_forward(self, payload: dict[str, Any]) -> UniFiRecord: ...
    async def update_port_forward(
        self, forward_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None: ...
    async def delete_port_forward(self, forward_id: str) -> bool: ...

    # ----- Observability --------------------------------------------------
    async def get_site_health(self) -> list[UniFiRecord]: ...
    async def get_wan_status(self) -> UniFiRecord: ...
    async def list_events(self, limit: int, hours: int) -> UniFiRecord: ...
    async def list_alarms(self, limit: int, archived: bool, hours: int) -> UniFiRecord: ...
    async def list_threat_detections(self, hours: int, limit: int, client: str) -> UniFiRecord: ...
    async def trigger_speedtest(self) -> UniFiRecord: ...
    async def get_speedtest_results(self, limit: int) -> list[UniFiRecord]: ...

    # ----- Stats & insights (read-only — Wave C) --------------------------
    async def get_system_info(self) -> UniFiRecord: ...
    async def get_gateway_stats(self) -> UniFiRecord: ...
    async def get_device_stats(self, mac: str) -> UniFiRecord | None: ...
    async def get_client_stats(self, mac: str) -> UniFiRecord | None: ...
    async def get_client_sessions(
        self, mac: str, start: int, end: int, limit: int
    ) -> list[UniFiRecord]: ...
    async def get_anomalies(self) -> list[UniFiRecord]: ...

    # ----- Site settings (Threat Mgmt, Honeypot, Teleport) ---------------
    async def get_setting(self, key: str) -> UniFiRecord: ...
    async def set_setting(self, key: str, patch: dict[str, Any]) -> UniFiRecord: ...
    async def get_global_network_config(self) -> UniFiRecord: ...


class StubBackend:
    """In-memory backend wrapping a single :class:`StubState` instance.

    The state is per-controller so two controllers in stub mode have isolated
    state. Methods are ``async def`` to match the protocol; under the hood they
    delegate synchronously.
    """

    def __init__(self, state: StubState) -> None:
        self.state = state

    # ----- Devices --------------------------------------------------------
    async def list_devices(self) -> list[UniFiRecord]:
        return self.state.list_devices()

    async def get_device_by_mac(self, mac: str) -> UniFiRecord | None:
        return self.state.find_device_by_mac(mac)

    async def update_device(self, device_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return self.state.update_device(device_id, patch)

    async def restart_device(self, mac: str) -> bool:
        return self.state.restart_device(mac)

    async def upgrade_device(self, mac: str) -> bool:
        return self.state.upgrade_device(mac)

    async def locate_device(self, mac: str, on: bool) -> bool:
        return self.state.locate_device(mac, on)

    async def set_port_state(
        self,
        device_mac: str,
        port_idx: int,
        *,
        enable: bool | None,
        poe_mode: str | None,
        portconf_id: str | None,
    ) -> UniFiRecord | None:
        return self.state.set_port_state(
            device_mac,
            port_idx,
            enable=enable,
            poe_mode=poe_mode,
            portconf_id=portconf_id,
        )

    # ----- Networks / VLANs -----------------------------------------------
    async def list_networks(self) -> list[UniFiRecord]:
        return self.state.list_networks()

    async def create_network(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_network(payload)

    async def update_network(self, network_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return self.state.update_network(network_id, patch)

    async def delete_network(self, network_id: str) -> bool:
        return self.state.delete_network(network_id)

    # ----- WLANs ----------------------------------------------------------
    async def list_wlans(self) -> list[UniFiRecord]:
        return self.state.list_wlans()

    async def create_wlan(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_wlan(payload)

    async def update_wlan(self, wlan_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return self.state.update_wlan(wlan_id, patch)

    async def delete_wlan(self, wlan_id: str) -> bool:
        return self.state.delete_wlan(wlan_id)

    # ----- Firewall -------------------------------------------------------
    async def list_firewall_rules(self) -> list[UniFiRecord]:
        return self.state.list_firewall_rules()

    async def create_firewall_rule(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_firewall_rule(payload)

    async def update_firewall_rule(self, rule_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return self.state.update_firewall_rule(rule_id, patch)

    async def delete_firewall_rule(self, rule_id: str) -> bool:
        return self.state.delete_firewall_rule(rule_id)

    # ----- Zone-Based Firewall (v2) ---------------------------------------
    async def list_firewall_policies(self) -> list[UniFiRecord]:
        return self.state.list_firewall_policies()

    async def list_firewall_zones(self) -> list[UniFiRecord]:
        return self.state.list_firewall_zones()

    # ----- Zone-Based Firewall writes (Integration API v1, ADR 0009) -------
    async def zone_firewall_state(self) -> ZoneFirewallState:
        return self.state.zone_firewall.state

    async def v1_network_id(self, network_id: str) -> str | None:
        for net in self.state.list_networks():
            if net.get("_id") == network_id:
                return stub_v1_network_id(net)
        return None

    async def list_v1_firewall_zones(self) -> list[UniFiRecord]:
        return self.state.zone_firewall.zones(self.state.list_networks())

    async def list_v1_firewall_policies(self) -> list[UniFiRecord]:
        return self.state.zone_firewall.list_policies()

    async def get_v1_firewall_policy(self, policy_id: str) -> UniFiRecord | None:
        return self.state.zone_firewall.get_policy(policy_id)

    async def create_v1_firewall_policy(self, body: dict[str, Any]) -> UniFiRecord:
        self.state._check_failure("create_v1_firewall_policy")
        return self.state.zone_firewall.create_policy(body)

    async def update_v1_firewall_policy(self, policy_id: str, body: dict[str, Any]) -> UniFiRecord:
        self.state._check_failure("update_v1_firewall_policy")
        return self.state.zone_firewall.update_policy(policy_id, body)

    async def delete_v1_firewall_policy(self, policy_id: str) -> bool:
        self.state._check_failure("delete_v1_firewall_policy")
        return self.state.zone_firewall.delete_policy(policy_id)

    # ----- Firewall groups ------------------------------------------------
    async def list_firewall_groups(self) -> list[UniFiRecord]:
        return self.state.list_firewall_groups()

    async def create_firewall_group(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_firewall_group(payload)

    async def update_firewall_group(
        self, group_id: str, payload: dict[str, Any]
    ) -> UniFiRecord | None:
        return self.state.update_firewall_group(group_id, payload)

    async def delete_firewall_group(self, group_id: str) -> bool:
        return self.state.delete_firewall_group(group_id)

    # ----- Static routes --------------------------------------------------
    async def list_routes(self) -> list[UniFiRecord]:
        return self.state.list_routes()

    async def create_route(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_route(payload)

    async def update_route(self, route_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return self.state.update_route(route_id, patch)

    async def delete_route(self, route_id: str) -> bool:
        return self.state.delete_route(route_id)

    # ----- Traffic rules (v2) ---------------------------------------------
    async def list_traffic_rules(self) -> list[UniFiRecord]:
        return self.state.list_traffic_rules()

    async def create_traffic_rule(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_traffic_rule(payload)

    async def update_traffic_rule(self, rule_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return self.state.update_traffic_rule(rule_id, patch)

    # ----- Traffic routes (v2) --------------------------------------------
    async def list_traffic_routes(self) -> list[UniFiRecord]:
        return self.state.list_traffic_routes()

    async def update_traffic_route(
        self, route_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None:
        return self.state.update_traffic_route(route_id, patch)

    # ----- Content filtering (v2 DNS) -------------------------------------
    async def list_content_filters(self) -> list[UniFiRecord]:
        return self.state.list_content_filters()

    async def update_content_filter(
        self, filter_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None:
        return self.state.update_content_filter(filter_id, patch)

    async def delete_content_filter(self, filter_id: str) -> bool:
        return self.state.delete_content_filter(filter_id)

    # ----- Dynamic DNS ----------------------------------------------------
    async def list_dynamic_dns(self) -> list[UniFiRecord]:
        return self.state.list_dynamic_dns()

    async def create_dynamic_dns(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_dynamic_dns(payload)

    async def update_dynamic_dns(self, ddns_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return self.state.update_dynamic_dns(ddns_id, patch)

    async def delete_dynamic_dns(self, ddns_id: str) -> bool:
        return self.state.delete_dynamic_dns(ddns_id)

    # ----- Port profiles --------------------------------------------------
    async def list_port_profiles(self) -> list[UniFiRecord]:
        return self.state.list_port_profiles()

    async def create_port_profile(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_port_profile(payload)

    async def update_port_profile(
        self, profile_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None:
        return self.state.update_port_profile(profile_id, patch)

    async def delete_port_profile(self, profile_id: str) -> bool:
        return self.state.delete_port_profile(profile_id)

    # ----- AP groups ------------------------------------------------------
    async def list_ap_groups(self) -> list[UniFiRecord]:
        return self.state.list_ap_groups()

    # ----- Clients --------------------------------------------------------
    async def list_clients(self) -> list[UniFiRecord]:
        return self.state.list_clients()

    async def block_client(self, mac: str) -> UniFiRecord | None:
        return self.state.block_client(mac)

    async def unblock_client(self, mac: str) -> UniFiRecord | None:
        return self.state.unblock_client(mac)

    async def reconnect_client(self, mac: str) -> bool:
        return self.state.reconnect_client(mac)

    async def top_talkers(self, limit: int) -> list[UniFiRecord]:
        return self.state.top_talkers(limit)

    # ----- DHCP leases ----------------------------------------------------
    async def list_dhcp_leases(self) -> list[UniFiRecord]:
        return self.state.list_dhcp_leases()

    async def find_user_by_mac(self, mac: str) -> UniFiRecord | None:
        return self.state.find_user_by_mac(mac)

    async def create_dhcp_lease(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_dhcp_lease(payload)

    async def update_dhcp_lease(self, user_id: str, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.update_dhcp_lease(user_id, payload)

    async def list_user_records(self) -> list[UniFiRecord]:
        return self.state.list_user_records()

    async def update_user(self, user_id: str, patch: dict[str, Any]) -> UniFiRecord:
        return self.state.update_user(user_id, patch)

    async def delete_dhcp_lease(self, lease_id: str) -> bool:
        return self.state.delete_dhcp_lease(lease_id)

    # ----- Port forwarding ------------------------------------------------
    async def list_port_forwards(self) -> list[UniFiRecord]:
        return self.state.list_port_forwards()

    async def create_port_forward(self, payload: dict[str, Any]) -> UniFiRecord:
        return self.state.create_port_forward(payload)

    async def update_port_forward(
        self, forward_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None:
        return self.state.update_port_forward(forward_id, patch)

    async def delete_port_forward(self, forward_id: str) -> bool:
        return self.state.delete_port_forward(forward_id)

    # ----- Observability --------------------------------------------------
    async def get_site_health(self) -> list[UniFiRecord]:
        return self.state.get_site_health()

    async def get_wan_status(self) -> UniFiRecord:
        return self.state.get_wan_status()

    @staticmethod
    def _stub_log(key: str, records: list[UniFiRecord]) -> UniFiRecord:
        # Same keys as the real client's envelope, so a caller (or a test)
        # cannot tell the shapes apart; ``source`` says it is the stub.
        return {
            "source": "stub mode (sample data, no controller was called)",
            "window": None,
            "window_fully_read": True,
            "total": len(records),
            "returned": len(records),
            "more_available": False,
            key: records,
        }

    async def list_events(self, limit: int, hours: int) -> UniFiRecord:
        return self._stub_log("events", self.state.list_events(limit))

    async def list_alarms(self, limit: int, archived: bool, hours: int) -> UniFiRecord:
        return self._stub_log("alarms", self.state.list_alarms(limit, archived))

    async def list_threat_detections(self, hours: int, limit: int, client: str) -> UniFiRecord:
        if client and client_matcher(client) is None:
            raise UniFiError(f"client must be an IP address or a MAC address, got {client!r}")
        end_ms = int(time.time() * 1000)
        start_ms = end_ms - hours * 3_600_000
        flow_rows, alert_rows = self.state.ips_rows(start_ms, end_ms)
        flows = [d for d in (detection_from_flow(r) for r in flow_rows) if d is not None]
        alerts = [detection_from_alert(r) for r in alert_rows]
        sources: list[dict[str, Any]] = [
            {"endpoint": "stub traffic-flows", "ok": True, "rows_read": len(flow_rows)},
            {"endpoint": "stub system-log/threat-alert", "ok": True, "rows_read": len(alert_rows)},
        ]
        return finish_detections(
            flows,
            alerts,
            sources=sources,
            failures=[],
            window=(hours, start_ms, end_ms),
            client=client,
            limit=limit,
        )

    async def trigger_speedtest(self) -> UniFiRecord:
        return self.state.trigger_speedtest()

    async def get_speedtest_results(self, limit: int) -> list[UniFiRecord]:
        return self.state.get_speedtest_results(limit)

    # ----- Stats & insights (read-only — Wave C) --------------------------
    async def get_system_info(self) -> UniFiRecord:
        return shape_system_info(self.state.get_system_info())

    async def get_gateway_stats(self) -> UniFiRecord:
        gateway = self.state.get_gateway_record()
        if gateway is None:
            return {}
        return shape_gateway_stats(gateway)

    async def get_device_stats(self, mac: str) -> UniFiRecord | None:
        record = next(
            (d for d in self.state.list_devices() if same_mac(d.get("mac"), mac)),
            None,
        )
        if record is None:
            return None
        return shape_device_stats(record)

    async def get_client_stats(self, mac: str) -> UniFiRecord | None:
        record = self.state.find_client_by_mac(mac)
        if record is None:
            return None
        return shape_client_stats(record)

    async def get_client_sessions(
        self, mac: str, start: int, end: int, limit: int
    ) -> list[UniFiRecord]:
        records = self.state.get_client_sessions(mac, start, end, limit)
        return [shape_session(r) for r in records]

    async def get_anomalies(self) -> list[UniFiRecord]:
        return self.state.get_anomalies()

    # ----- Site settings --------------------------------------------------
    async def get_setting(self, key: str) -> UniFiRecord:
        return self.state.get_setting(key)

    async def set_setting(self, key: str, patch: dict[str, Any]) -> UniFiRecord:
        return self.state.set_setting(key, patch)

    async def get_global_network_config(self) -> UniFiRecord:
        return self.state.get_global_network_config()


class RealBackend:
    """Async backend wrapping a :class:`UniFiClient` for real HTTP calls.

    A few methods (``set_port_state``, ``get_wan_status``) need the same small
    composition the legacy server.py did: list devices to find the ``_id``,
    filter health to find the WAN subsystem record. The composition lives here
    once instead of inside every tool.
    """

    def __init__(self, client: UniFiClient, write_api: WriteApi = "auto") -> None:
        self.client = client
        # Network and WLAN writes route through here (ADR 0008); reads stay
        # on the private client.
        self.writes = IntegrationWrites(client, write_api)

    # ----- Devices --------------------------------------------------------
    async def list_devices(self) -> list[UniFiRecord]:
        return await self.client.list_devices()

    async def get_device_by_mac(self, mac: str) -> UniFiRecord | None:
        devices = await self.client.list_devices()
        return next((d for d in devices if same_mac(d.get("mac"), mac)), None)

    async def update_device(self, device_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        record = await self.client.update_device(device_id, patch)
        if record:
            return record
        # A 2xx whose ``data`` list is empty is still a successful write.
        # Returning None here made the tools report "device not found" for a
        # change that had been applied. Re-read the record; if the listing
        # does not have it either, return what was written.
        devices = await self.client.list_devices()
        current = next(
            (d for d in devices if isinstance(d, dict) and d.get("_id") == device_id), None
        )
        return current if current is not None else {"_id": device_id, **patch}

    async def restart_device(self, mac: str) -> bool:
        await self.client.restart_device(mac)
        return True

    async def upgrade_device(self, mac: str) -> bool:
        await self.client.upgrade_device(mac)
        return True

    async def locate_device(self, mac: str, on: bool) -> bool:
        await self.client.locate_device(mac, on)
        return True

    async def set_port_state(
        self,
        device_mac: str,
        port_idx: int,
        *,
        enable: bool | None,
        poe_mode: str | None,
        portconf_id: str | None,
    ) -> UniFiRecord | None:
        # The whole override list is read, edited and sent back. Two ports set
        # at once would each start from the same list, and the second write
        # would undo the first.
        async with write_lock(self.client):
            return await self._set_port_state(device_mac, port_idx, enable, poe_mode, portconf_id)

    async def _set_port_state(
        self,
        device_mac: str,
        port_idx: int,
        enable: bool | None,
        poe_mode: str | None,
        portconf_id: str | None,
    ) -> UniFiRecord | None:
        devices = await self.client.list_devices()
        target = next((d for d in devices if same_mac(d.get("mac"), device_mac)), None)
        if target is None:
            return None
        # Same rule as the stub: only a port the device itself reports can be
        # overridden. Without this, a port number the device does not have
        # (999, say) was written as an override, and a device with no port
        # table at all was written to as if it were a switch.
        ports = target.get("port_table")
        if not isinstance(ports, list) or not any(
            isinstance(p, dict) and p.get("port_idx") == port_idx for p in ports
        ):
            return None
        device_id = target.get("_id")
        if not device_id:
            raise UniFiError(f"device {device_mac} has no _id")
        existing = list(target.get("port_overrides") or [])
        # The controller replaces port_overrides wholesale, so the new entry
        # for this port must start from the current one or every other field
        # on the same port (profile, PoE mode, name) silently reverts.
        current = next((o for o in existing if o.get("port_idx") == port_idx), None)
        override: dict[str, Any] = dict(current) if current else {}
        override["port_idx"] = port_idx
        if enable is not None:
            override["enable"] = enable
        if poe_mode:
            override["poe_mode"] = poe_mode
        if portconf_id:
            override["portconf_id"] = portconf_id
        existing = [o for o in existing if o.get("port_idx") != port_idx]
        existing.append(override)
        return await self.client.set_port_state(device_id, existing)

    # ----- Networks / VLANs -----------------------------------------------
    async def list_networks(self) -> list[UniFiRecord]:
        return await self.client.list_networks()

    async def create_network(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.writes.create_network(payload)

    async def update_network(self, network_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return await self.writes.update_network(network_id, patch)

    async def delete_network(self, network_id: str) -> bool:
        return await self.writes.delete_network(network_id)

    # ----- WLANs ----------------------------------------------------------
    async def list_wlans(self) -> list[UniFiRecord]:
        return await self.client.list_wlans()

    async def create_wlan(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.writes.create_wlan(payload)

    async def update_wlan(self, wlan_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return await self.writes.update_wlan(wlan_id, patch)

    async def delete_wlan(self, wlan_id: str) -> bool:
        return await self.writes.delete_wlan(wlan_id)

    # ----- Firewall -------------------------------------------------------
    async def list_firewall_rules(self) -> list[UniFiRecord]:
        return await self.client.list_firewall_rules()

    async def create_firewall_rule(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.client.create_firewall_rule(payload)

    async def update_firewall_rule(self, rule_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return await self.client.update_firewall_rule(rule_id, patch)

    async def delete_firewall_rule(self, rule_id: str) -> bool:
        return await self.client.delete_firewall_rule(rule_id)

    # ----- Zone-Based Firewall (v2) ---------------------------------------
    async def list_firewall_policies(self) -> list[UniFiRecord]:
        return await self.client.list_firewall_policies()

    async def list_firewall_zones(self) -> list[UniFiRecord]:
        return await self.client.list_firewall_zones()

    # ----- Zone-Based Firewall writes (Integration API v1, ADR 0009) -------
    async def zone_firewall_state(self) -> ZoneFirewallState:
        return await self.writes.zone_firewall_state()

    async def v1_network_id(self, network_id: str) -> str | None:
        for net in await self.client.list_networks():
            if net.get("_id") == network_id:
                ext = net.get("external_id")
                return ext if isinstance(ext, str) and ext else None
        return None

    async def list_v1_firewall_zones(self) -> list[UniFiRecord]:
        return await self.writes.list_firewall_zones()

    async def list_v1_firewall_policies(self) -> list[UniFiRecord]:
        return await self.writes.list_firewall_policies()

    async def get_v1_firewall_policy(self, policy_id: str) -> UniFiRecord | None:
        return await self.writes.get_firewall_policy(policy_id)

    async def create_v1_firewall_policy(self, body: dict[str, Any]) -> UniFiRecord:
        return await self.writes.create_firewall_policy(body)

    async def update_v1_firewall_policy(self, policy_id: str, body: dict[str, Any]) -> UniFiRecord:
        return await self.writes.update_firewall_policy(policy_id, body)

    async def delete_v1_firewall_policy(self, policy_id: str) -> bool:
        return await self.writes.delete_firewall_policy(policy_id)

    # ----- Firewall groups ------------------------------------------------
    async def list_firewall_groups(self) -> list[UniFiRecord]:
        return await self.client.list_firewall_groups()

    async def create_firewall_group(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.client.create_firewall_group(payload)

    async def update_firewall_group(
        self, group_id: str, payload: dict[str, Any]
    ) -> UniFiRecord | None:
        return await self.client.update_firewall_group(group_id, payload)

    async def delete_firewall_group(self, group_id: str) -> bool:
        return await self.client.delete_firewall_group(group_id)

    # ----- Static routes --------------------------------------------------
    async def list_routes(self) -> list[UniFiRecord]:
        return await self.client.list_routes()

    async def create_route(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.client.create_route(payload)

    async def update_route(self, route_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return await self.client.update_route(route_id, patch)

    async def delete_route(self, route_id: str) -> bool:
        return await self.client.delete_route(route_id)

    # ----- Traffic rules (v2) ---------------------------------------------
    async def list_traffic_rules(self) -> list[UniFiRecord]:
        return await self.client.list_traffic_rules()

    async def create_traffic_rule(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.client.create_traffic_rule(payload)

    async def update_traffic_rule(self, rule_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return await self.client.update_traffic_rule(rule_id, patch)

    # ----- Traffic routes (v2) --------------------------------------------
    async def list_traffic_routes(self) -> list[UniFiRecord]:
        return await self.client.list_traffic_routes()

    async def update_traffic_route(
        self, route_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None:
        return await self.client.update_traffic_route(route_id, patch)

    # ----- Content filtering (v2 DNS) -------------------------------------
    async def list_content_filters(self) -> list[UniFiRecord]:
        return await self.client.list_content_filters()

    async def update_content_filter(
        self, filter_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None:
        return await self.client.update_content_filter(filter_id, patch)

    async def delete_content_filter(self, filter_id: str) -> bool:
        return await self.client.delete_content_filter(filter_id)

    # ----- Dynamic DNS ----------------------------------------------------
    async def list_dynamic_dns(self) -> list[UniFiRecord]:
        return await self.client.list_dynamic_dns()

    async def create_dynamic_dns(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.client.create_dynamic_dns(payload)

    async def update_dynamic_dns(self, ddns_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return await self.client.update_dynamic_dns(ddns_id, patch)

    async def delete_dynamic_dns(self, ddns_id: str) -> bool:
        return await self.client.delete_dynamic_dns(ddns_id)

    # ----- Port profiles --------------------------------------------------
    async def list_port_profiles(self) -> list[UniFiRecord]:
        return await self.client.list_port_profiles()

    async def create_port_profile(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.client.create_port_profile(payload)

    async def update_port_profile(
        self, profile_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None:
        return await self.client.update_port_profile(profile_id, patch)

    async def delete_port_profile(self, profile_id: str) -> bool:
        return await self.client.delete_port_profile(profile_id)

    # ----- AP groups ------------------------------------------------------
    async def list_ap_groups(self) -> list[UniFiRecord]:
        return await self.client.list_ap_groups()

    # ----- Clients --------------------------------------------------------
    async def list_clients(self) -> list[UniFiRecord]:
        return await self.client.list_clients()

    # The controller keys its stamgr commands on the MAC it stores (lower
    # case, colon separated); send that form whatever the caller typed.
    async def block_client(self, mac: str) -> UniFiRecord | None:
        return await self.client.block_client(normalize_mac(mac))

    async def unblock_client(self, mac: str) -> UniFiRecord | None:
        return await self.client.unblock_client(normalize_mac(mac))

    async def reconnect_client(self, mac: str) -> bool:
        await self.client.reconnect_client(normalize_mac(mac))
        return True

    async def top_talkers(self, limit: int) -> list[UniFiRecord]:
        return await self.client.list_top_talkers(limit)

    # ----- DHCP leases ----------------------------------------------------
    async def list_dhcp_leases(self) -> list[UniFiRecord]:
        return await self.client.list_dhcp_leases()

    async def find_user_by_mac(self, mac: str) -> UniFiRecord | None:
        return await self.client.find_user_by_mac(mac)

    async def create_dhcp_lease(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.client.create_dhcp_lease(payload)

    async def update_dhcp_lease(self, user_id: str, payload: dict[str, Any]) -> UniFiRecord:
        return await self.client.update_dhcp_lease(user_id, payload)

    async def list_user_records(self) -> list[UniFiRecord]:
        return await self.client.list_user_records()

    async def update_user(self, user_id: str, patch: dict[str, Any]) -> UniFiRecord:
        return await self.client.update_user(user_id, patch)

    async def delete_dhcp_lease(self, lease_id: str) -> bool:
        return await self.client.delete_dhcp_lease(lease_id)

    # ----- Port forwarding ------------------------------------------------
    async def list_port_forwards(self) -> list[UniFiRecord]:
        return await self.client.list_port_forwards()

    async def create_port_forward(self, payload: dict[str, Any]) -> UniFiRecord:
        return await self.client.create_port_forward(payload)

    async def update_port_forward(
        self, forward_id: str, patch: dict[str, Any]
    ) -> UniFiRecord | None:
        return await self.client.update_port_forward(forward_id, patch)

    async def delete_port_forward(self, forward_id: str) -> bool:
        return await self.client.delete_port_forward(forward_id)

    # ----- Observability --------------------------------------------------
    async def get_site_health(self) -> list[UniFiRecord]:
        return await self.client.get_site_health()

    async def get_wan_status(self) -> UniFiRecord:
        health = await self.client.get_site_health()
        for h in health:
            if isinstance(h, dict) and h.get("subsystem") == "wan":
                return h
        return {"subsystem": "wan", "status": "unknown"}

    async def list_events(self, limit: int, hours: int) -> UniFiRecord:
        return await self.client.list_events(limit, hours)

    async def list_alarms(self, limit: int, archived: bool, hours: int) -> UniFiRecord:
        return await self.client.list_alarms(limit, archived, hours)

    async def list_threat_detections(self, hours: int, limit: int, client: str) -> UniFiRecord:
        return await self.client.list_threat_detections(hours, limit, client)

    async def trigger_speedtest(self) -> UniFiRecord:
        return await self.client.trigger_speedtest()

    async def get_speedtest_results(self, limit: int) -> list[UniFiRecord]:
        return await self.client.get_speedtest_results(limit)

    # ----- Stats & insights (read-only — Wave C) --------------------------
    async def get_system_info(self) -> UniFiRecord:
        return shape_system_info(await self.client.get_system_info())

    async def get_gateway_stats(self) -> UniFiRecord:
        devices = await self.client.list_devices()
        gateway = next(
            (d for d in devices if isinstance(d, dict) and d.get("type") in GATEWAY_TYPES),
            None,
        )
        if gateway is None:
            return {}
        return shape_gateway_stats(gateway)

    async def get_device_stats(self, mac: str) -> UniFiRecord | None:
        devices = await self.client.list_devices()
        record = next(
            (d for d in devices if isinstance(d, dict) and same_mac(d.get("mac"), mac)),
            None,
        )
        if record is None:
            return None
        return shape_device_stats(record)

    async def get_client_stats(self, mac: str) -> UniFiRecord | None:
        record = await self.client.get_client_by_mac(mac)
        if record is None:
            return None
        return shape_client_stats(record)

    async def get_client_sessions(
        self, mac: str, start: int, end: int, limit: int
    ) -> list[UniFiRecord]:
        records = await self.client.get_client_sessions(mac, start, end, limit)
        return [shape_session(r) for r in records]

    async def get_anomalies(self) -> list[UniFiRecord]:
        return await self.client.get_anomalies()

    # ----- Site settings --------------------------------------------------
    async def get_setting(self, key: str) -> UniFiRecord:
        return await self.client.get_setting(key)

    async def set_setting(self, key: str, patch: dict[str, Any]) -> UniFiRecord:
        record = await self.client.set_setting(key, patch)
        # A 2xx with no record is still a successful write. Tools report the
        # state from this record, and an empty one reads as "off".
        if record:
            return record
        try:
            return await self.client.get_setting(key)
        except UniFiError as exc:
            mark_accepted_but_unread(exc)
            raise

    async def get_global_network_config(self) -> UniFiRecord:
        return await self.client.get_global_network_config()


@runtime_checkable
class ProtectBackend(Protocol):
    """Async surface every Protect tool calls into.

    Implementations: :class:`ProtectStubBackend` (in-memory) and
    :class:`ProtectRealBackend` (HTTP via :class:`ProtectClient`).
    """

    # ----- Cameras --------------------------------------------------------
    async def list_cameras(self) -> list[UniFiRecord]: ...
    async def get_camera(self, camera_id: str) -> UniFiRecord | None: ...
    async def update_camera(self, camera_id: str, patch: dict[str, Any]) -> UniFiRecord | None: ...

    # ----- Chimes ---------------------------------------------------------
    async def list_chimes(self) -> list[UniFiRecord]: ...
    async def get_chime(self, chime_id: str) -> UniFiRecord | None: ...
    async def update_chime(self, chime_id: str, patch: dict[str, Any]) -> UniFiRecord | None: ...
    async def list_ringtones(self) -> list[UniFiRecord] | None: ...

    # ----- Events ---------------------------------------------------------
    async def list_events(
        self, types: list[str], start_ms: int, end_ms: int, limit: int
    ) -> list[UniFiRecord]: ...

    # ----- Snapshots / thumbnails ----------------------------------------
    async def get_snapshot(self, camera_id: str) -> bytes: ...
    async def get_event_thumbnail(self, event_id: str) -> bytes: ...

    # ----- Recordings -----------------------------------------------------
    async def list_recordings(
        self, camera_id: str, start_ms: int, end_ms: int
    ) -> list[UniFiRecord]: ...


class ProtectStubBackend:
    """In-memory backend wrapping a single :class:`ProtectStubState` instance.

    Per-controller state isolation matches :class:`StubBackend`. Methods are
    ``async def`` to satisfy :class:`ProtectBackend`; under the hood they
    delegate synchronously to the state machine.
    """

    def __init__(self, state: ProtectStubState) -> None:
        self.state = state

    async def list_cameras(self) -> list[UniFiRecord]:
        return self.state.list_cameras()

    async def get_camera(self, camera_id: str) -> UniFiRecord | None:
        return self.state.get_camera(camera_id)

    async def update_camera(self, camera_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return self.state.update_camera(camera_id, patch)

    async def list_chimes(self) -> list[UniFiRecord]:
        return self.state.list_chimes()

    async def get_chime(self, chime_id: str) -> UniFiRecord | None:
        return self.state.get_chime(chime_id)

    async def update_chime(self, chime_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        return self.state.update_chime(chime_id, patch)

    async def list_ringtones(self) -> list[UniFiRecord] | None:
        return self.state.list_ringtones()

    async def list_events(
        self, types: list[str], start_ms: int, end_ms: int, limit: int
    ) -> list[UniFiRecord]:
        return self.state.list_events(types, start_ms, end_ms, limit)

    async def get_snapshot(self, camera_id: str) -> bytes:
        return self.state.get_snapshot(camera_id)

    async def get_event_thumbnail(self, event_id: str) -> bytes:
        return self.state.get_event_thumbnail(event_id)

    async def list_recordings(
        self, camera_id: str, start_ms: int, end_ms: int
    ) -> list[UniFiRecord]:
        return self.state.list_recordings(camera_id, start_ms, end_ms)


class ProtectRealBackend:
    """Async backend wrapping a :class:`ProtectClient` for real HTTP calls."""

    def __init__(self, client: ProtectClient) -> None:
        self.client = client

    async def list_cameras(self) -> list[UniFiRecord]:
        return await self.client.list_cameras()

    async def get_camera(self, camera_id: str) -> UniFiRecord | None:
        # Protect returns the camera dict directly; we coerce 404-like empties
        # to None so tools can render a clean "not found" error.
        record = await self.client.get_camera(camera_id)
        if not record:
            return None
        return record

    async def update_camera(self, camera_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        record = await self.client.update_camera(camera_id, patch)
        if not record:
            # A 2xx with no body says nothing about what was stored: read it.
            try:
                record = await self.client.get_camera(camera_id)
            except UniFiError as exc:
                mark_accepted_but_unread(exc)
                raise
        if not record:
            return None
        # Protect can answer 200 and leave out a setting it does not know. For
        # the privacy mask, "it worked" would then mean a camera still filming.
        missed = [
            f"{section}.{key}"
            for section, inner in patch.items()
            for key, value in inner.items()
            if not isinstance(record.get(section), dict) or record[section].get(key) != value
        ]
        if missed:
            error = UniFiError(
                f"Protect accepted the request, but the camera record does not show "
                f"{', '.join(missed)} as requested, so the change is not confirmed. This "
                f"Protect version may not support it. Check the camera in the Protect app."
            )
            error.outcome_unknown = True
            raise error
        return record

    async def list_chimes(self) -> list[UniFiRecord]:
        return await self.client.list_chimes()

    async def get_chime(self, chime_id: str) -> UniFiRecord | None:
        return await self.client.get_chime(chime_id) or None

    async def update_chime(self, chime_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        record = await self.client.update_chime(chime_id, patch)
        if not record:
            # A 2xx with no body says nothing about what was stored: read it.
            try:
                record = await self.client.get_chime(chime_id)
            except UniFiError as exc:
                mark_accepted_but_unread(exc)
                raise
        return record or None

    async def list_ringtones(self) -> list[UniFiRecord] | None:
        return await self.client.list_ringtones()

    async def list_events(
        self, types: list[str], start_ms: int, end_ms: int, limit: int
    ) -> list[UniFiRecord]:
        return await self.client.list_events(types, start_ms, end_ms, limit)

    async def get_snapshot(self, camera_id: str) -> bytes:
        return await self.client.get_snapshot(camera_id)

    async def get_event_thumbnail(self, event_id: str) -> bytes:
        return await self.client.get_event_thumbnail(event_id)

    async def list_recordings(
        self, camera_id: str, start_ms: int, end_ms: int
    ) -> list[UniFiRecord]:
        return await self.client.list_recordings(camera_id, start_ms, end_ms)


@runtime_checkable
class AccessBackend(Protocol):
    """Async surface every Access tool calls into.

    Implementations: :class:`AccessStubBackend` (in-memory) and
    :class:`AccessRealBackend` (HTTP via :class:`AccessClient`). v0.10 ships
    read-only methods only — the write surface is gated by a future Option B
    decision (see ``docs/v0.10-access-module.md``).
    """

    # ----- Doors ----------------------------------------------------------
    async def list_doors(self) -> list[UniFiRecord]: ...
    async def get_door(self, door_id: str) -> UniFiRecord | None: ...
    async def list_door_groups(self) -> list[UniFiRecord]: ...

    # ----- Policies -------------------------------------------------------
    async def list_access_policies(self) -> list[UniFiRecord]: ...
    async def get_access_policy(self, policy_id: str) -> UniFiRecord | None: ...

    # ----- Credentials ----------------------------------------------------
    async def list_credentials(self) -> list[UniFiRecord]: ...
    async def get_credential(self, credential_id: str) -> UniFiRecord | None: ...

    # ----- Visitors -------------------------------------------------------
    async def list_visitors(self) -> list[UniFiRecord]: ...
    async def get_visitor(self, visitor_id: str) -> UniFiRecord | None: ...

    # ----- Events ---------------------------------------------------------
    async def list_events(
        self,
        start_ms: int,
        end_ms: int,
        limit: int,
        result: str = "",
        door_id: str = "",
    ) -> list[UniFiRecord]: ...

    # ----- Devices --------------------------------------------------------
    async def list_devices(self) -> list[UniFiRecord]: ...
    async def get_device(self, device_id: str) -> UniFiRecord | None: ...

    # ----- System ---------------------------------------------------------
    async def get_system_info(self) -> UniFiRecord: ...
    async def list_users(self) -> list[UniFiRecord]: ...


class AccessStubBackend:
    """In-memory backend wrapping a single :class:`AccessStubState` instance.

    Per-controller state isolation matches :class:`StubBackend` and
    :class:`ProtectStubBackend`. Methods are ``async def`` to satisfy
    :class:`AccessBackend`; under the hood they delegate synchronously to the
    state machine.
    """

    def __init__(self, state: AccessStubState) -> None:
        self.state = state

    async def list_doors(self) -> list[UniFiRecord]:
        return self.state.list_doors()

    async def get_door(self, door_id: str) -> UniFiRecord | None:
        return self.state.get_door(door_id)

    async def list_door_groups(self) -> list[UniFiRecord]:
        return self.state.list_door_groups()

    async def list_access_policies(self) -> list[UniFiRecord]:
        return self.state.list_access_policies()

    async def get_access_policy(self, policy_id: str) -> UniFiRecord | None:
        return self.state.get_access_policy(policy_id)

    async def list_credentials(self) -> list[UniFiRecord]:
        return self.state.list_credentials()

    async def get_credential(self, credential_id: str) -> UniFiRecord | None:
        return self.state.get_credential(credential_id)

    async def list_visitors(self) -> list[UniFiRecord]:
        return self.state.list_visitors()

    async def get_visitor(self, visitor_id: str) -> UniFiRecord | None:
        return self.state.get_visitor(visitor_id)

    async def list_events(
        self,
        start_ms: int,
        end_ms: int,
        limit: int,
        result: str = "",
        door_id: str = "",
    ) -> list[UniFiRecord]:
        return self.state.list_events(start_ms, end_ms, limit, result=result, door_id=door_id)

    async def list_devices(self) -> list[UniFiRecord]:
        return self.state.list_devices()

    async def get_device(self, device_id: str) -> UniFiRecord | None:
        return self.state.get_device(device_id)

    async def get_system_info(self) -> UniFiRecord:
        return self.state.get_system_info()

    async def list_users(self) -> list[UniFiRecord]:
        return self.state.list_users()


class AccessRealBackend:
    """Async backend wrapping an :class:`AccessClient` for real HTTP calls.

    The Access API surfaces ``GET /resource/{id}`` for every singular lookup;
    we coerce empty-object responses to ``None`` so tool error envelopes show
    a clean "not found" message instead of an empty record.
    """

    def __init__(self, client: AccessClient) -> None:
        self.client = client

    async def list_doors(self) -> list[UniFiRecord]:
        return await self.client.list_doors()

    async def get_door(self, door_id: str) -> UniFiRecord | None:
        record = await self.client.get_door(door_id)
        return record if record else None

    async def list_door_groups(self) -> list[UniFiRecord]:
        return await self.client.list_door_groups()

    async def list_access_policies(self) -> list[UniFiRecord]:
        return await self.client.list_access_policies()

    async def get_access_policy(self, policy_id: str) -> UniFiRecord | None:
        record = await self.client.get_access_policy(policy_id)
        return record if record else None

    async def list_credentials(self) -> list[UniFiRecord]:
        return await self.client.list_credentials()

    async def get_credential(self, credential_id: str) -> UniFiRecord | None:
        record = await self.client.get_credential(credential_id)
        return record if record else None

    async def list_visitors(self) -> list[UniFiRecord]:
        return await self.client.list_visitors()

    async def get_visitor(self, visitor_id: str) -> UniFiRecord | None:
        record = await self.client.get_visitor(visitor_id)
        return record if record else None

    async def list_events(
        self,
        start_ms: int,
        end_ms: int,
        limit: int,
        result: str = "",
        door_id: str = "",
    ) -> list[UniFiRecord]:
        return await self.client.list_events(
            start_ms, end_ms, limit, result=result, door_id=door_id
        )

    async def list_devices(self) -> list[UniFiRecord]:
        return await self.client.list_devices()

    async def get_device(self, device_id: str) -> UniFiRecord | None:
        record = await self.client.get_device(device_id)
        return record if record else None

    async def get_system_info(self) -> UniFiRecord:
        return await self.client.get_system_info()

    async def list_users(self) -> list[UniFiRecord]:
        return await self.client.list_users()


__all__ = [
    "AccessBackend",
    "AccessRealBackend",
    "AccessStubBackend",
    "Backend",
    "ProtectBackend",
    "ProtectRealBackend",
    "ProtectStubBackend",
    "RealBackend",
    "StubBackend",
]
