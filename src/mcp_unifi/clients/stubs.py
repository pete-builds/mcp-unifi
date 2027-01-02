"""Realistic stub responses for the UniFi controller API.

Used when ``stub_mode=True`` (the default). Payloads mirror the shape returned
by the legacy ``/api/s/<site>/...`` endpoints on a UniFi OS gateway. Field
names come from public UniFi documentation and community write-ups; no code
was copied from any reference implementation.

The state machine holds in-memory data so create/update/delete tools behave
consistently within a single container lifetime. State resets on restart. Each
``StubState`` instance is fully independent so tests can exercise it in
isolation. Multi-controller stub mode (Step 3) gives each controller its own
:class:`StubState` via :func:`make_stub_state`; there is no module-level
singleton.
"""

from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from typing import Any

from mcp_unifi.clients.errors import UniFiError
from mcp_unifi.clients.mac import normalize_mac, same_mac
from mcp_unifi.clients.stats_shape import (
    GATEWAY_TYPES,
    shape_speedtest_results,
    shape_top_talkers,
)
from mcp_unifi.clients.zone_firewall_stubs import ZoneFirewallStubState
from mcp_unifi.models import UniFiRecord

#: The stub site's ``site_id``. Network 11 stores it as a UUID string.
SITE_ID = "5b0c1d2e-3f40-4a51-8b62-7c83d94ea5f6"

# Fixed ids for the records other seeds point at, so tests stay deterministic.
# On Network 11 every ``_id`` is a UUID, and networks and WLANs keep their old
# 24-hex ObjectId as ``legacy_id`` (LIVE-ID-SHAPES, probed 2026-11-27).
_NET_DEFAULT_ID = "88a83e2a-5611-4d56-9a4e-4dc5d6cd2f43"
_NET_DEFAULT_LEGACY_ID = "6a0525dd18ec98252c8a08cc"
_NET_WAN_ID = "c1a2b3d4-0e1f-4a2b-9c3d-4e5f6a7b8c9d"
_NET_WAN_LEGACY_ID = "6a0525dd18ec98252c8a08cd"
_WLAN_HOME_ID = "4f1e2d3c-5b6a-4978-8a9b-0c1d2e3f4a5b"
_WLAN_HOME_LEGACY_ID = "6a0525dd18ec98252c8a08ce"
_AP_GROUP_DEFAULT_ID = "e214de6d-20bc-4237-866b-5a65d5901460"
_ZONE_LAN_ID = "9add6b63-aca0-4331-be66-83f6c01e126e"
_ZONE_WAN_ID = "d7e8f9a0-1b2c-4d3e-8f4a-5b6c7d8e9f0a"
_SETTING_GUEST_ACCESS_ID = "e2f3a4b5-6c7d-4e8f-9a0b-1c2d3e4f5a6b"


def _uid() -> str:
    """A UUID string, the shape Network 11 gives every record ``_id``."""
    return str(uuid.uuid4())


def _legacy_id() -> str:
    """24-character hex string in the shape of a Mongo ObjectId (``legacy_id``)."""
    return uuid.uuid4().hex[:24]


def _ts() -> int:
    return int(time.time())


# ---------------------------------------------------------------------------
# Seed state — what a freshly-unboxed UCG-Fiber + U7 Pro looks like
# ---------------------------------------------------------------------------


def _seed_devices() -> list[UniFiRecord]:
    return [
        {
            "_id": _uid(),
            "mac": "f4:e2:c6:00:00:01",
            "type": "ugw",
            "model": "UCGFiber",
            "name": "Gateway",
            "ip": "192.168.1.1",
            "version": "9.0.108",
            "adopted": True,
            "state": 1,
            "uptime": 482311,
            "num_sta": 12,
            "satisfaction": 99,
            "locating": False,
            # Stats fields mirror a live UCG-Fiber gateway record so the Wave C
            # read-only stats tools have plausible state to shape offline.
            "tx_bytes": 9_900_000_000,
            "rx_bytes": 42_000_000_000,
            "last_wan_ip": "203.0.113.42",
            "speedtest-status": "Idle",
            "system-stats": {"cpu": "11.7", "mem": "82.3", "uptime": "482311"},
            "temperatures": [
                {"name": "Local", "type": "board", "value": 48.5},
                {"name": "CPU", "type": "cpu", "value": 51.8},
                {"name": "PMIC", "type": "board", "value": 54.6},
            ],
        },
        {
            "_id": _uid(),
            "mac": "f4:e2:c6:00:00:02",
            "type": "uap",
            "model": "U7Pro",
            "name": "U7 Pro - Living Room",
            "ip": "192.168.1.2",
            "version": "7.0.92",
            "adopted": True,
            "state": 1,
            "uptime": 482010,
            "num_sta": 12,
            "satisfaction": 98,
            "locating": False,
            "led_override": "default",
            "led_override_color": "#0000ff",
            "led_override_color_brightness": 100,
            "radio_table": [
                {"radio": "ng", "channel": 6, "ht": 20, "tx_power": 23},
                {"radio": "na", "channel": 36, "ht": 80, "tx_power": 26},
                {"radio": "6e", "channel": 37, "ht": 160, "tx_power": 24},
            ],
            # Stats fields for the Wave C read-only device-stats tool.
            "tx_bytes": 204_000_000_000,
            "rx_bytes": 40_000_000_000,
            "system-stats": {"cpu": "6.4", "mem": "44.0", "uptime": "482010"},
            "stat": {
                "ap": {
                    "tx_packets": 184_899_174,
                    "rx_packets": 76_426_931,
                    "tx_retries": 185_271_001,
                }
            },
        },
        {
            "_id": _uid(),
            "mac": "f4:e2:c6:00:00:03",
            "type": "usw",
            "model": "USW24PoE",
            "name": "Switch - Office",
            "ip": "192.168.1.3",
            "version": "7.0.50",
            "adopted": True,
            "state": 1,
            "uptime": 481000,
            "num_sta": 6,
            "satisfaction": 97,
            "locating": False,
            "ether_lighting": {"mode": "speed", "brightness": 100, "behavior": "breath"},
            "lcm_brightness": 80,
            "lcm_orientation_override": 0,
            "lcm_night_mode_begins": "22:00",
            "lcm_night_mode_ends": "08:00",
            "port_table": [
                {"port_idx": i, "enable": True, "poe_mode": "auto", "portconf_id": ""}
                for i in range(1, 25)
            ],
        },
    ]


def _seed_networks() -> list[UniFiRecord]:
    return [
        {
            "_id": _NET_DEFAULT_ID,
            "legacy_id": _NET_DEFAULT_LEGACY_ID,
            "firewall_zone_id": _ZONE_LAN_ID,
            "name": "Default",
            "purpose": "corporate",
            "vlan_enabled": False,
            "vlan": None,
            "ip_subnet": "192.168.1.1/24",
            "dhcpd_enabled": True,
            "dhcpd_start": "192.168.1.100",
            "dhcpd_stop": "192.168.1.200",
            "domain_name": "localdomain",
            "site_id": SITE_ID,
            "enabled": True,
            # IPv6 keys mirror a real UCG-Fiber LAN networkconf record so the
            # IPv6 tools have plausible state to read-modify-write offline.
            "ipv6_interface_type": "none",
            "ipv6_client_address_assignment": "slaac",
            "ipv6_ra_enabled": True,
            "ipv6_setting_preference": "auto",
            "dhcpdv6_dns_auto": True,
        },
        {
            "_id": _NET_WAN_ID,
            "legacy_id": _NET_WAN_LEGACY_ID,
            "name": "Internet 1",
            "purpose": "wan",
            "attr_no_delete": True,
            "site_id": SITE_ID,
            "enabled": True,
            # IPv6 keys mirror a real UCG-Fiber WAN networkconf record with
            # DHCPv6 prefix delegation enabled (the live gateway state). A LAN
            # can only enable PD when a WAN actually delegates a prefix, so the
            # stub WAN advertises PD so stub-mode PD-enable exercises the binding.
            "wan_networkgroup": "WAN",
            "wan_type_v6": "dhcpv6",
            "ipv6_wan_delegation_type": "pd",
            # No explicit size key: mirrors the live record's
            # auto=false-with-no-size inconsistency the set_wan_ipv6 fix
            # normalises. The PD-LAN binding only needs delegation_type=="pd".
            "wan_dhcpv6_pd_size_auto": False,
            "wan_ipv6_dns_preference": "auto",
            "ipv6_setting_preference": "auto",
        },
    ]


def _seed_wlans(network_id: str) -> list[UniFiRecord]:
    return [
        {
            "_id": _WLAN_HOME_ID,
            "legacy_id": _WLAN_HOME_LEGACY_ID,
            "name": "Home",
            "enabled": True,
            "security": "wpapsk",
            "wpa_mode": "wpa2",
            "x_passphrase": "[REDACTED]",
            "networkconf_id": network_id,
            "is_guest": False,
            "hide_ssid": False,
            "wlan_band": "both",
        },
    ]


def _seed_firewall_rules() -> list[UniFiRecord]:
    return [
        {
            "_id": _uid(),
            "name": "Allow established/related",
            "ruleset": "WAN_IN",
            "rule_index": 2000,
            "action": "accept",
            "enabled": True,
            "protocol": "all",
            "state_established": True,
            "state_related": True,
        },
    ]


def _seed_firewall_zones() -> list[UniFiRecord]:
    """Seed the two default Zone-Based Firewall zones.

    Mirrors the ``/v2/api/site/<site>/firewall/zone`` record shape (a bare
    list): ``name``, ``zone_key``, ``default_zone``, ``attr_no_edit`` and the
    ``network_ids`` the zone spans. Shape taken from a captured controller
    response, not invented here.
    """
    return [
        {
            "_id": _ZONE_LAN_ID,
            "name": "LAN",
            "zone_key": "lan",
            "default_zone": True,
            "attr_no_edit": True,
            "network_ids": [_NET_DEFAULT_ID],
        },
        {
            "_id": _ZONE_WAN_ID,
            "name": "WAN",
            "zone_key": "wan",
            "default_zone": True,
            "attr_no_edit": True,
            "network_ids": [],
        },
    ]


def _seed_firewall_policies(zones: list[UniFiRecord]) -> list[UniFiRecord]:
    """Seed one predefined return-traffic WAN-to-LAN policy.

    Mirrors the ``/v2/api/site/<site>/firewall-policies`` record shape: an
    ``action`` (``ALLOW``/``BLOCK``/``REJECT``), ``enabled``, ``predefined``,
    ``connection_state_type``, ``index``, ``protocol``, and
    ``source``/``destination`` objects that name a zone by ``zone_id``. The
    seed is a ``RESPOND_ONLY`` allowance, which captured controller data
    shows is how the return-traffic boilerplate is marked, so that like the
    established/related rule in :func:`_seed_firewall_rules` the default
    ``audit_open_ports`` answer has nothing to flag; tests append their own
    policies on top.
    """
    by_key = {str(z.get("zone_key")): str(z["_id"]) for z in zones}
    endpoint = {
        "matching_target": "ANY",
        "port_matching_type": "ANY",
        "match_opposite_ports": False,
    }
    return [
        {
            "_id": _uid(),
            "name": "Allow Return Traffic",
            "action": "ALLOW",
            "enabled": True,
            "predefined": True,
            "index": 10000,
            "protocol": "all",
            "ip_version": "BOTH",
            "connection_state_type": "RESPOND_ONLY",
            "connection_states": [],
            "create_allow_respond": True,
            "logging": False,
            "match_ip_sec": False,
            "match_opposite_protocol": False,
            "icmp_typename": "ANY",
            "icmp_v6_typename": "ANY",
            "description": "",
            "source": {"zone_id": by_key["wan"], **endpoint},
            "destination": {"zone_id": by_key["lan"], **endpoint},
            "schedule": {"mode": "ALWAYS", "repeat_on_days": [], "time_all_day": True},
        },
    ]


def _seed_firewall_groups() -> list[UniFiRecord]:
    """Seed one reusable firewall group of each common type.

    Mirrors the ``/rest/firewallgroup`` record shape: a ``group_type`` of
    ``address-group`` / ``ipv6-address-group`` / ``port-group`` and a
    ``group_members`` string list. Real gateways start empty; the seed gives
    the read/update/delete tools plausible state to round-trip offline.
    """
    return [
        {
            "_id": _uid(),
            "name": "RFC1918",
            "group_type": "address-group",
            "group_members": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            "site_id": SITE_ID,
        },
        {
            "_id": _uid(),
            "name": "Web Ports",
            "group_type": "port-group",
            "group_members": ["80", "443"],
            "site_id": SITE_ID,
        },
    ]


def _seed_routes() -> list[UniFiRecord]:
    """Seed one static (next-hop) route.

    Mirrors the ``/rest/routing`` record shape: a static route carries a
    ``type`` of ``static-route``, the destination CIDR in
    ``static-route_network``, the next hop in ``static-route_nexthop``, and an
    administrative ``static-route_distance``.
    """
    return [
        {
            "_id": _uid(),
            "name": "Lab subnet via firewall",
            "type": "static-route",
            "static-route_network": "10.99.0.0/24",
            "static-route_nexthop": "192.168.1.254",
            "static-route_distance": 1,
            "static-route_type": "nexthop-route",
            "enabled": True,
            "site_id": SITE_ID,
        },
    ]


def _seed_traffic_rules() -> list[UniFiRecord]:
    """Seed one v2 traffic rule.

    Mirrors the ``/v2/api/site/<site>/trafficrules`` record shape: an
    ``action`` (``BLOCK``/``ALLOW``), a ``matching_target``, and an
    ``enabled`` flag. The v2 surface returns a bare list, not the legacy
    envelope.
    """
    return [
        {
            "_id": _uid(),
            "action": "BLOCK",
            "matching_target": "INTERNET",
            "target_devices": [],
            "enabled": True,
            "description": "Block guest devices from the internet (sample)",
        },
    ]


def _seed_traffic_routes() -> list[UniFiRecord]:
    """Seed one v2 traffic route (policy-based routing).

    Mirrors the ``/v2/api/site/<site>/trafficroutes`` record shape: a
    ``next_hop`` / interface selection, a ``matching_target``, a
    ``kill_switch_enabled`` flag (present on VPN-client routes), and
    ``enabled``.
    """
    return [
        {
            "_id": _uid(),
            "matching_target": "DOMAIN",
            "domains": [{"domain": "example.com", "port_ranges": [], "ports": []}],
            "next_hop": "",
            "network_id": "",
            "kill_switch_enabled": False,
            "enabled": True,
        },
    ]


def _seed_content_filters(network_id: str) -> list[UniFiRecord]:
    """Seed one DNS content-filtering profile.

    Mirrors the ``/v2/api/site/<site>/content-filtering`` record shape probed
    live on a UCG-Fiber (UniFi Network 10.4.57, 2026-06-12): a ``name``, an
    ``enabled`` flag, a ``categories`` list (blocked DNS-category enum values),
    per-domain ``allow_list`` / ``block_list`` overrides, ``client_macs`` and
    ``network_ids`` scope, a ``safe_search`` list, and a ``schedule`` block.
    The v2 surface returns a bare list, not the legacy envelope.
    """
    return [
        {
            "_id": _uid(),
            "name": "adblock",
            "enabled": True,
            "categories": ["ADVERTISEMENT"],
            "allow_list": [],
            "block_list": [],
            "client_macs": [],
            "network_ids": [network_id],
            "safe_search": [],
            "schedule": {"mode": "ALWAYS"},
        },
    ]


def _seed_dynamic_dns() -> list[UniFiRecord]:
    """Seed Dynamic DNS as empty.

    Mirrors the ``/rest/dynamicdns`` collection, which is empty on this
    gateway (probed live 2026-06-12). Tests exercise the create/update/delete
    round-trip from an empty starting point, matching production reality.
    """
    return []


def _seed_ap_groups() -> list[UniFiRecord]:
    """Seed the default AP group that ships with every UniFi controller.

    Real controllers always have at least one AP group. The ``attr_hidden_id``
    field marks the auto-created "default" group; ``create_wlan`` defaults its
    ``ap_group_ids`` to whichever group carries that marker (falling back to
    the first group if none is marked).
    """
    return [
        {
            "_id": _AP_GROUP_DEFAULT_ID,
            "name": "Default",
            "attr_hidden_id": "default",
            "device_macs": ["f4:e2:c6:00:00:02"],
            "site_id": SITE_ID,
        },
    ]


def _seed_port_profiles() -> list[UniFiRecord]:
    return [
        {
            "_id": _uid(),
            "name": "All",
            "site_id": SITE_ID,
            "native_networkconf_id": "",
            "forward": "all",
            "poe_mode": "auto",
        },
        {
            "_id": _uid(),
            "name": "Disabled",
            "site_id": SITE_ID,
            "forward": "disabled",
            "poe_mode": "off",
        },
    ]


def _seed_clients() -> list[UniFiRecord]:
    """Realistic snapshot of clients on a small home network.

    Field names follow the legacy controller ``/stat/sta`` shape: a mix of
    wireless and wired clients, with signal/satisfaction populated only for
    wireless. Last-seen timestamps fan out across the past day so callers can
    test recency filters meaningfully.

    Every seed client carries a name, so each also carries ``noted: true``:
    the controller sets that flag on a record with a name or a note (a UI
    rename on Network 11.0.99 flipped it alongside ``name``, issue #219).
    """
    now = _ts()
    return [
        {
            "_id": _uid(),
            "mac": "aa:bb:cc:00:00:01",
            "hostname": "petes-laptop",
            "name": "Pete's MacBook",
            "noted": True,
            "ip": "192.168.1.101",
            "is_wired": False,
            "blocked": False,
            "network": "Default",
            "essid": "Home",
            "ap_mac": "f4:e2:c6:00:00:02",
            "channel": 36,
            "radio": "na",
            "signal": -52,
            "rssi": 42,
            "satisfaction": 96,
            "tx_rate": 866000,
            "rx_rate": 866000,
            "tx_bytes": 1_200_000_000,
            "rx_bytes": 8_400_000_000,
            "uptime": 14523,
            "last_seen": now - 5,
            "first_seen": now - 14523,
        },
        {
            "_id": _uid(),
            "mac": "aa:bb:cc:00:00:02",
            "hostname": "iphone-15",
            "name": "iPhone 15",
            "noted": True,
            "ip": "192.168.1.102",
            "is_wired": False,
            "blocked": False,
            "network": "Default",
            "essid": "Home",
            "ap_mac": "f4:e2:c6:00:00:02",
            "channel": 36,
            "radio": "na",
            "signal": -64,
            "rssi": 30,
            "satisfaction": 88,
            "tx_rate": 433000,
            "rx_rate": 433000,
            "tx_bytes": 240_000_000,
            "rx_bytes": 1_900_000_000,
            "uptime": 86342,
            "last_seen": now - 12,
            "first_seen": now - 86342,
        },
        {
            "_id": _uid(),
            "mac": "aa:bb:cc:00:00:03",
            "hostname": "nas",
            "name": "Synology NAS",
            "noted": True,
            "ip": "192.168.1.10",
            "is_wired": True,
            "blocked": False,
            "network": "Default",
            "sw_mac": "f4:e2:c6:00:00:03",
            "sw_port": 5,
            "tx_bytes": 18_000_000_000,
            "rx_bytes": 4_500_000_000,
            "uptime": 2580412,
            "last_seen": now - 1,
            "first_seen": now - 2580412,
        },
        {
            "_id": _uid(),
            "mac": "aa:bb:cc:00:00:04",
            "hostname": "echo-dot",
            "name": "Echo Dot",
            "noted": True,
            "ip": "192.168.1.150",
            "is_wired": False,
            "blocked": False,
            "network": "Default",
            "essid": "Home",
            "ap_mac": "f4:e2:c6:00:00:02",
            "channel": 6,
            "radio": "ng",
            "signal": -71,
            "rssi": 23,
            "satisfaction": 72,
            "tx_rate": 144400,
            "rx_rate": 144400,
            "tx_bytes": 60_000_000,
            "rx_bytes": 220_000_000,
            "uptime": 432198,
            "last_seen": now - 30,
            "first_seen": now - 432198,
        },
    ]


def _seed_dhcp_leases(network: UniFiRecord) -> list[UniFiRecord]:
    """Static DHCP reservations.

    On Network 11 a reservation's ``network_id`` is the network's ``legacy_id``
    (24-hex), while ``last_connection_network_id`` is its UUID ``_id``. A user
    record has no ``legacy_id`` of its own.

    UniFi stores fixed leases on the ``user`` object with
    ``use_fixedip=true``. The seed list intentionally mirrors that shape so
    callers can list / create / delete reservations in stub mode.
    """
    return [
        {
            "_id": _uid(),
            "mac": "aa:bb:cc:00:00:03",
            "name": "Synology NAS",
            "hostname": "nas",
            "use_fixedip": True,
            "fixed_ip": "192.168.1.10",
            "network_id": network["legacy_id"],
            "last_connection_network_id": network["_id"],
            "noted": True,
        },
    ]


def _seed_port_forwards() -> list[UniFiRecord]:
    return [
        {
            "_id": _uid(),
            "name": "HTTPS to NAS",
            "enabled": True,
            "src": "any",
            "proto": "tcp",
            "fwd": "192.168.1.10",
            "fwd_port": "443",
            "dst_port": "443",
            "log": False,
        },
    ]


def _seed_events() -> list[UniFiRecord]:
    now = _ts()
    return [
        {
            "_id": _uid(),
            "time": now - 60,
            "datetime": "stub",
            "key": "EVT_LU_Connected",
            "msg": "Pete's MacBook connected to Home",
            "subsystem": "wlan",
        },
        {
            "_id": _uid(),
            "time": now - 3600,
            "datetime": "stub",
            "key": "EVT_GW_WANConnected",
            "msg": "WAN link is up (2.0 Gbps)",
            "subsystem": "wan",
        },
    ]


def _seed_alarms() -> list[UniFiRecord]:
    now = _ts()
    return [
        {
            "_id": _uid(),
            "time": now - 7200,
            "datetime": "stub",
            "archived": False,
            "key": "EVT_AP_Lost_Contact",
            "msg": "AP U7 Pro - Living Room briefly lost contact",
            "subsystem": "lan",
        },
    ]


def _seed_ips_rows() -> tuple[list[UniFiRecord], list[UniFiRecord]]:
    """Raw IPS rows in the two v2 shapes ``list_threat_detections`` reads.

    ``traffic-flows`` rows (ports, signature, action) and
    ``system-log/threat-alert`` rows (alert key, ``SRC_IP`` / ``DST_IP``
    parameters), shaped like :mod:`mcp_unifi.clients.system_log` documents.
    The second alert repeats the first flow, so the merge has a duplicate to
    drop; the third is a honeypot hit that only the alert log carries.
    Local ends are the seeded stub clients; remote ends are documentation
    ranges, never a real network's.
    """
    now_ms = _ts() * 1000
    flows: list[UniFiRecord] = [
        {
            "id": "stubflow0000000000000001",
            "time": now_ms - 5 * 60_000,
            "action": "blocked",
            "direction": "outgoing",
            "protocol": "TCP",
            "risk": "high",
            "source": {
                "ip": "192.168.1.10",
                "port": 51514,
                "mac": "aa:bb:cc:00:00:03",
                "client_name": "Synology NAS",
            },
            "destination": {"ip": "198.51.100.23", "port": 443},
            "policies": [
                {
                    "type": "INTRUSION_PREVENTION",
                    "name": "ET CINS Active Threat Intelligence Poor Reputation IP",
                    "ips_category": "CIARMY",
                }
            ],
            "ips": {
                "signature": "ET CINS Active Threat Intelligence Poor Reputation IP group 42",
                "signature_id": 2403341,
                "category_name": "ciarmy",
            },
        },
    ]
    alerts: list[UniFiRecord] = [
        {
            "id": "stubalert000000000000001",
            "timestamp": now_ms - 50 * 60_000,
            "category": "SECURITY",
            "subcategory": "SECURITY_INTRUSION_PREVENTION",
            "event": "THREAT_DETECTED",
            "key": "THREAT_DETECTED_V3",
            "severity": "MEDIUM",
            "title_raw": "Threat Detected",
            "message_raw": (
                "A network intrusion attempt from {SRC_IP} to {DST_IP} has been detected."
            ),
            "parameters": {
                "SRC_IP": {"id": "203.0.113.77", "name": "203.0.113.77"},
                "DST_IP": {"id": "192.168.1.102", "name": "192.168.1.102"},
            },
        },
        {
            "id": "stubalert000000000000002",
            "timestamp": now_ms - 5 * 60_000 + 1_000,
            "category": "SECURITY",
            "subcategory": "SECURITY_INTRUSION_PREVENTION",
            "event": "THREAT_BLOCKED",
            "key": "THREAT_BLOCKED_V3",
            "severity": "HIGH",
            "title_raw": "Threat Detected and Blocked",
            "parameters": {
                "SRC_IP": {"id": "192.168.1.10", "name": "192.168.1.10"},
                "DST_IP": {"id": "198.51.100.23", "name": "198.51.100.23"},
            },
        },
        {
            "id": "stubalert000000000000003",
            "timestamp": now_ms - 3 * 3_600_000,
            "category": "SECURITY",
            "subcategory": "SECURITY_HONEYPOT",
            "event": "HONEYPOT_HIT_DETECTED",
            "key": "HONEYPOT_HIT_DETECTED_V2",
            "severity": "HIGH",
            "title_raw": "Honeypot Triggered",
            "parameters": {
                "CLIENT": {"id": "aa:bb:cc:00:00:04", "name": "Echo Dot"},
                "DST_IP": {"id": "192.168.1.250", "name": "192.168.1.250"},
            },
        },
    ]
    return flows, alerts


def _seed_health() -> list[UniFiRecord]:
    return [
        {
            "subsystem": "wan",
            "status": "ok",
            "gw_name": "Gateway",
            "gw_mac": "f4:e2:c6:00:00:01",
            "wan_ip": "203.0.113.42",
            "isp_name": "Empire Internet Access",
            "speedtest_status": "Idle",
            "uptime": 482311,
            "latency": 8,
            "xput_up": 1820.5,
            "xput_down": 1985.2,
        },
        {"subsystem": "lan", "status": "ok", "num_user": 12, "num_guest": 0},
        {"subsystem": "wlan", "status": "ok", "num_ap": 1, "num_user": 8},
        {"subsystem": "www", "status": "ok"},
        {"subsystem": "vpn", "status": "warning", "num_active": 0},
    ]


#: Predefined mDNS service codes as listed on a live UCG-Fiber (Network 11.0.99).
STUB_MDNS_PREDEFINED_CODES: tuple[str, ...] = (
    "amazon_devices",
    "android_tv_remote",
    "apple_airDrop",
    "apple_airPlay",
    "apple_file_sharing",
    "apple_iChat",
    "apple_iTunes",
    "aqara",
    "bose",
    "dns_service_discovery",
    "ftp_servers",
    "google_chromecast",
    "homeKit",
    "matter_network",
    "philips_hue",
    "printers",
    "roku",
    "scanners",
    "sonos",
    "spotify_connect",
    "ssh_servers",
    "time_capsule",
    "web_servers",
    "windows_file_sharing_samba",
)


def _seed_settings(default_network_id: str) -> dict[str, UniFiRecord]:
    """Seed per-key controller settings.

    Mirrors the shape returned by ``/rest/setting/<key>`` on a UCG-Fiber fw
    5.1.12.33296 controller. Only the keys touched by the Threat Management,
    Honeypot, and Teleport tools are seeded for now; ``get_setting`` returns
    ``{}`` for any other key (matching the controller's behavior for
    not-yet-materialised setting records).
    """
    return {
        "guest_access": {
            "_id": _SETTING_GUEST_ACCESS_ID,
            "key": "guest_access",
            "site_id": SITE_ID,
            "portal_enabled": True,
            "auth": "none",
            "expire": 480,
            "expire_number": 8,
            "expire_unit": 60,
            "portal_customized": False,
            "redirect_enabled": False,
            "restricted_subnet_1": "192.168.0.0/16",
            "payment_enabled": None,
            "voucher_enabled": None,
            "facebook_wifi_enabled": None,
        },
        "ips": {
            "_id": _uid(),
            "key": "ips",
            "site_id": SITE_ID,
            "ips_mode": "off",
            "enabled_categories": [],
            "enabled_networks": [default_network_id],
            "honeypot": [],
            "honeypot_enabled": False,
            "endpoint_scanning": False,
            "ad_blocking_enabled": False,
            "dns_filtering": False,
            "memory_optimized": True,
            "advanced_filtering_preference": "manual",
        },
        "mdns": {
            # Shape probed read-only on a UCG-Fiber, Network 11.0.99
            # (2026-12-05): GET /rest/setting/mdns. Mode "auto" with every
            # predefined service listed and no custom services. On Network 11
            # enabled_for here only mirrors the v2 global network config.
            "_id": _uid(),
            "key": "mdns",
            "site_id": SITE_ID,
            "mode": "auto",
            "enabled_for": "none",
            "enabled_for_network_ids": [],
            "predefined_services": [{"code": c} for c in STUB_MDNS_PREDEFINED_CODES],
            "custom_services": [],
        },
        "lcm": {
            "_id": _uid(),
            "key": "lcm",
            "site_id": SITE_ID,
            "enabled": True,
            "brightness": 80,
            "idle_timeout": 300,
            "sync": True,
            "touch_event": True,
        },
        "ether_lighting": {
            # Shape probed read-only on a UDM-SE (2026-12-30):
            # GET /rest/setting/ether_lighting. Colors carry no "#".
            "_id": _uid(),
            "key": "ether_lighting",
            "site_id": SITE_ID,
            "speed_defaults": [
                {"key": "FE", "raw_color_hex": "FFC105"},
                {"key": "GbE", "raw_color_hex": "FFFFFF"},
                {"key": "2.5GbE", "raw_color_hex": "0515FF"},
                {"key": "10GbE", "raw_color_hex": "FFFFFF"},
            ],
            "speed_overrides": [{"key": "GbE", "raw_color_hex": "00ff2d"}],
            "network_defaults": [
                {"key": default_network_id, "raw_color_hex": "0544ff"},
                {"key": "none", "raw_color_hex": "ffffff"},
            ],
            "network_overrides": [],
        },
        "teleport": {
            "_id": _uid(),
            "key": "teleport",
            "site_id": SITE_ID,
            "enabled": False,
        },
    }


def _seed_speedtest_results() -> list[UniFiRecord]:
    """Seed past speed-test runs.

    Carries both the canonical ``xput_upload`` (matches the live controller
    field) and the back-compat alias ``xput_up`` (matches the documented
    return shape callers already expect). The :class:`UniFiClient` performs
    the same projection on real responses.
    """
    now = _ts()
    return [
        {
            "_id": _uid(),
            "time": (now - 86400) * 1000,
            "xput_up": 1820.5,
            "xput_upload": 1820.5,
            "xput_download": 1985.2,
            "latency": 8,
            "server": {"city": "New York, NY", "provider": "Ubiquiti"},
        },
    ]


def _seed_sysinfo() -> UniFiRecord:
    """Seed a ``/stat/sysinfo`` record.

    Mirrors the shape probed live on a UCG-Fiber (UniFi Network 10.4.57,
    2026-06-12): controller version/build, hostname, uptime, device type, and
    update-availability flags.
    """
    return {
        "version": "10.4.57",
        "previous_version": "10.3.58",
        "build": "atag_10.4.57_34628",
        "hostname": "Cloud-Gateway-Fiber",
        "name": "Cloud Gateway Fiber",
        "uptime": 420934,
        "timezone": "America/New_York",
        "ubnt_device_type": "UDMA6A8",
        "udm_version": "UCGF.ipq9574.v5.1.15",
        "console_display_version": "5.1.15",
        "update_available": False,
        "update_downloaded": False,
        "is_cloud_console": False,
    }


def _seed_anomalies() -> list[UniFiRecord]:
    """Seed one client anomaly.

    Mirrors the ``/stat/anomalies`` record shape probed live (2026-06-12): an
    ``anomaly`` enum string, the affected client ``mac``, and a list of
    epoch-ms ``timestamps``.
    """
    now_ms = _ts() * 1000
    return [
        {
            "anomaly": "USER_HIGH_TCP_LATENCY",
            "mac": "aa:bb:cc:00:00:04",
            "timestamps": [now_ms - 3_600_000, now_ms - 1_800_000, now_ms - 300_000],
        },
    ]


def _seed_sessions() -> list[UniFiRecord]:
    """Seed recent client connection sessions.

    Mirrors the ``POST /stat/session`` record shape probed live (2026-06-12):
    one row per association with ``assoc_time`` (epoch seconds), ``duration``,
    throughput counters, and client identity. Spread across the past day so
    callers can test the newest-first ordering and time-window filter.
    """
    now = _ts()
    return [
        {
            "_id": _uid(),
            "mac": "aa:bb:cc:00:00:01",
            "hostname": "petes-laptop",
            "name": "Pete's MacBook",
            "ip": "192.168.1.101",
            "assoc_time": now - 3600,
            "duration": 3600,
            "rx_bytes": 8_400_000_000,
            "tx_bytes": 1_200_000_000,
            "is_wired": False,
            "is_guest": False,
            "ap_mac": "f4:e2:c6:00:00:02",
            "satisfaction": 96,
        },
        {
            "_id": _uid(),
            "mac": "aa:bb:cc:00:00:02",
            "hostname": "iphone-15",
            "name": "iPhone 15",
            "ip": "192.168.1.102",
            "assoc_time": now - 86400,
            "duration": 7200,
            "rx_bytes": 1_900_000_000,
            "tx_bytes": 240_000_000,
            "is_wired": False,
            "is_guest": False,
            "ap_mac": "f4:e2:c6:00:00:02",
            "satisfaction": 88,
        },
    ]


# ---------------------------------------------------------------------------
# Stub state container
# ---------------------------------------------------------------------------


class StubState:
    """In-memory mock controller state.

    A fresh instance always starts from seeded data. The dispatcher gives each
    controller its own :class:`StubState` (see :func:`make_stub_state`); tests
    construct their own to avoid cross-test pollution.
    """

    def __init__(self) -> None:
        self.devices: list[UniFiRecord] = _seed_devices()
        self.networks: list[UniFiRecord] = _seed_networks()
        default_net_id: str = self.networks[0]["_id"]
        self.wlans: list[UniFiRecord] = _seed_wlans(default_net_id)
        self.firewall_rules: list[UniFiRecord] = _seed_firewall_rules()
        self.firewall_groups: list[UniFiRecord] = _seed_firewall_groups()
        self.firewall_zones: list[UniFiRecord] = _seed_firewall_zones()
        self.firewall_policies: list[UniFiRecord] = _seed_firewall_policies(self.firewall_zones)
        # Integration API (v1) zone policies; starts on legacy rulesets.
        self.zone_firewall = ZoneFirewallStubState()
        self.routes: list[UniFiRecord] = _seed_routes()
        self.traffic_rules: list[UniFiRecord] = _seed_traffic_rules()
        self.traffic_routes: list[UniFiRecord] = _seed_traffic_routes()
        self.content_filters: list[UniFiRecord] = _seed_content_filters(default_net_id)
        self.dynamic_dns: list[UniFiRecord] = _seed_dynamic_dns()
        self.port_profiles: list[UniFiRecord] = _seed_port_profiles()
        self.ap_groups: list[UniFiRecord] = _seed_ap_groups()
        self.clients: list[UniFiRecord] = _seed_clients()
        self.dhcp_leases: list[UniFiRecord] = _seed_dhcp_leases(self.networks[0])
        self.port_forwards: list[UniFiRecord] = _seed_port_forwards()
        self.events: list[UniFiRecord] = _seed_events()
        self.alarms: list[UniFiRecord] = _seed_alarms()
        self.ips_flows, self.threat_alerts = _seed_ips_rows()
        self.health: list[UniFiRecord] = _seed_health()
        self.speedtest_results: list[UniFiRecord] = _seed_speedtest_results()
        self.sysinfo: UniFiRecord = _seed_sysinfo()
        self.anomalies: list[UniFiRecord] = _seed_anomalies()
        self.sessions: list[UniFiRecord] = _seed_sessions()
        self.settings: dict[str, UniFiRecord] = _seed_settings(default_net_id)
        # v2 ``global/config/network`` (Network 11). Shape from the live probe.
        self.global_network_config: UniFiRecord = {
            "mdns_enabled_for": "none",
            "mdns_enabled_for_network_ids": [],
            "igmp_snooping_for": "none",
            "igmp_snooping_for_network_ids": [],
        }
        self.audit_log: list[UniFiRecord] = []  # records of block/unblock/reconnect/etc.
        # Failure-injection queue: maps method name to a FIFO deque of
        # exceptions to raise on subsequent calls. Used by property tests
        # (Hypothesis) to verify rollback correctness on the composites.
        self._failure_queue: dict[str, deque[BaseException]] = defaultdict(deque)

    # ----- Failure injection (test helper) --------------------------------
    def fail_next(self, method_name: str, exception: BaseException) -> None:
        """Queue an exception to be raised on the next call to ``method_name``.

        The first invocation of ``method_name`` after this call consumes the
        queued exception, raises it, and clears that one entry. Multiple
        queued failures for the same method are honored in FIFO order. Tests
        use this to deterministically fail one sub-step of a composite and
        then verify rollback restores the prior state.

        This helper is purely additive — it does not alter the behavior of
        any existing :class:`StubState` method outside of consuming a queued
        failure when one is present.
        """
        self._failure_queue[method_name].append(exception)

    def _check_failure(self, method_name: str) -> None:
        """Raise and consume a queued failure for ``method_name`` if any."""
        queue = self._failure_queue.get(method_name)
        if queue:
            raise queue.popleft()

    # ----- Devices --------------------------------------------------------
    def list_devices(self) -> list[UniFiRecord]:
        return self.devices

    def find_device_by_mac(self, mac: str) -> UniFiRecord | None:
        for d in self.devices:
            if same_mac(d.get("mac"), mac):
                return d
        return None

    def update_device(self, device_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        """Merge ``patch`` into the device record matching ``device_id``."""
        self._check_failure("update_device")
        for dev in self.devices:
            if dev.get("_id") == device_id:
                dev.update(patch)
                self.audit_log.append(
                    {
                        "action": "update_device",
                        "device_id": device_id,
                        "fields": sorted(patch),
                        "ts": _ts(),
                    }
                )
                return dev
        return None

    def restart_device(self, mac: str) -> bool:
        self._check_failure("restart_device")
        dev = self.find_device_by_mac(mac)
        if dev is None:
            return False
        dev["state"] = 5  # UniFi: 5 == "restarting"
        self.audit_log.append({"action": "restart_device", "mac": mac, "ts": _ts()})
        return True

    #: MACs whose stub upgrade never completes (the device stays on its old
    #: version), so tests can drive the rolling-update job into a timeout.
    stuck_upgrades: set[str]

    def upgrade_device(self, mac: str) -> bool:
        """Install the offered firmware at once: the stub has no reboot window."""
        self._check_failure("upgrade_device")
        dev = self.find_device_by_mac(mac)
        if dev is None:
            return False
        self.audit_log.append({"action": "upgrade_device", "mac": mac, "ts": _ts()})
        if str(dev.get("mac", "")).lower() in getattr(self, "stuck_upgrades", set()):
            return True
        target = dev.get("upgrade_to_firmware")
        if target:
            dev["version"] = target
        dev["upgradable"] = False
        dev.pop("upgrade_to_firmware", None)
        dev["state"] = 1
        return True

    def locate_device(self, mac: str, on: bool) -> bool:
        self._check_failure("locate_device")
        dev = self.find_device_by_mac(mac)
        if dev is None:
            return False
        dev["locating"] = on
        self.audit_log.append({"action": "locate_device", "mac": mac, "on": on, "ts": _ts()})
        return True

    def set_port_state(
        self,
        device_mac: str,
        port_idx: int,
        *,
        enable: bool | None = None,
        poe_mode: str | None = None,
        portconf_id: str | None = None,
    ) -> UniFiRecord | None:
        self._check_failure("set_port_state")
        dev = self.find_device_by_mac(device_mac)
        if dev is None:
            return None
        port_table: list[UniFiRecord] = dev.get("port_table") or []
        for port in port_table:
            if port.get("port_idx") == port_idx:
                if enable is not None:
                    port["enable"] = enable
                if poe_mode is not None:
                    port["poe_mode"] = poe_mode
                if portconf_id is not None:
                    port["portconf_id"] = portconf_id
                self.audit_log.append(
                    {
                        "action": "set_port_state",
                        "mac": device_mac,
                        "port_idx": port_idx,
                        "ts": _ts(),
                    }
                )
                return port
        return None

    # ----- Networks / VLANs -----------------------------------------------
    def list_networks(self) -> list[UniFiRecord]:
        return self.networks

    def create_network(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_network")
        record: UniFiRecord = {
            "_id": _uid(),
            "legacy_id": _legacy_id(),
            "site_id": SITE_ID,
            "enabled": True,
            **payload,
        }
        self.networks.append(record)
        return record

    def update_network(self, network_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_network")
        for net in self.networks:
            if net.get("_id") == network_id:
                net.update(patch)
                return net
        return None

    def delete_network(self, network_id: str) -> bool:
        self._check_failure("delete_network")
        # A real console refuses to delete a record it marks attr_no_delete
        # (the WAN network). The stub used to drop it, which let a restore
        # plan that deleted the WAN pass the suite.
        for net in self.networks:
            if net.get("_id") == network_id and net.get("attr_no_delete"):
                raise UniFiError(
                    f"UniFi API error 400: network {network_id} is attr_no_delete "
                    "and cannot be deleted"
                )
        before = len(self.networks)
        self.networks = [n for n in self.networks if n.get("_id") != network_id]
        return len(self.networks) < before

    # ----- WLANs ----------------------------------------------------------
    def list_wlans(self) -> list[UniFiRecord]:
        return self.wlans

    def create_wlan(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_wlan")
        record: UniFiRecord = {
            "_id": _uid(),
            "legacy_id": _legacy_id(),
            "enabled": True,
            **payload,
        }
        # Don't echo the passphrase back in stub responses.
        if "x_passphrase" in record:
            record["x_passphrase"] = "[REDACTED]"  # noqa: S105 - redaction sentinel
        self.wlans.append(record)
        return record

    def update_wlan(self, wlan_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_wlan")
        for wlan in self.wlans:
            if wlan.get("_id") == wlan_id:
                wlan.update(patch)
                if "x_passphrase" in wlan:
                    wlan["x_passphrase"] = "[REDACTED]"  # noqa: S105 - redaction sentinel
                return wlan
        return None

    def delete_wlan(self, wlan_id: str) -> bool:
        self._check_failure("delete_wlan")
        before = len(self.wlans)
        self.wlans = [w for w in self.wlans if w.get("_id") != wlan_id]
        return len(self.wlans) < before

    # ----- Firewall -------------------------------------------------------
    def list_firewall_rules(self) -> list[UniFiRecord]:
        return self.firewall_rules

    # ----- Zone-Based Firewall (v2, read-only) -----------------------------
    def list_firewall_policies(self) -> list[UniFiRecord]:
        return self.firewall_policies

    def list_firewall_zones(self) -> list[UniFiRecord]:
        return self.firewall_zones

    def create_firewall_rule(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_firewall_rule")
        record: UniFiRecord = {"_id": _uid(), "enabled": True, **payload}
        self.firewall_rules.append(record)
        return record

    def update_firewall_rule(self, rule_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_firewall_rule")
        for rule in self.firewall_rules:
            if rule.get("_id") == rule_id:
                rule.update(patch)
                return rule
        return None

    def delete_firewall_rule(self, rule_id: str) -> bool:
        self._check_failure("delete_firewall_rule")
        before = len(self.firewall_rules)
        self.firewall_rules = [r for r in self.firewall_rules if r.get("_id") != rule_id]
        return len(self.firewall_rules) < before

    # ----- Firewall groups ------------------------------------------------
    def list_firewall_groups(self) -> list[UniFiRecord]:
        return self.firewall_groups

    def create_firewall_group(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_firewall_group")
        record: UniFiRecord = {"_id": _uid(), "site_id": SITE_ID, **payload}
        self.firewall_groups.append(record)
        return record

    def update_firewall_group(self, group_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_firewall_group")
        for group in self.firewall_groups:
            if group.get("_id") == group_id:
                group.update(patch)
                return group
        return None

    def delete_firewall_group(self, group_id: str) -> bool:
        self._check_failure("delete_firewall_group")
        before = len(self.firewall_groups)
        self.firewall_groups = [g for g in self.firewall_groups if g.get("_id") != group_id]
        return len(self.firewall_groups) < before

    # ----- Static routes --------------------------------------------------
    def list_routes(self) -> list[UniFiRecord]:
        return self.routes

    def create_route(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_route")
        record: UniFiRecord = {"_id": _uid(), "site_id": SITE_ID, "enabled": True, **payload}
        self.routes.append(record)
        return record

    def update_route(self, route_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_route")
        for route in self.routes:
            if route.get("_id") == route_id:
                route.update(patch)
                return route
        return None

    def delete_route(self, route_id: str) -> bool:
        self._check_failure("delete_route")
        before = len(self.routes)
        self.routes = [r for r in self.routes if r.get("_id") != route_id]
        return len(self.routes) < before

    # ----- Traffic rules (v2) ---------------------------------------------
    def list_traffic_rules(self) -> list[UniFiRecord]:
        return self.traffic_rules

    def create_traffic_rule(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_traffic_rule")
        record: UniFiRecord = {"_id": _uid(), "enabled": True, **payload}
        self.traffic_rules.append(record)
        return record

    def update_traffic_rule(self, rule_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_traffic_rule")
        for rule in self.traffic_rules:
            if rule.get("_id") == rule_id:
                rule.update(patch)
                return rule
        return None

    # ----- Traffic routes (v2) --------------------------------------------
    def list_traffic_routes(self) -> list[UniFiRecord]:
        return self.traffic_routes

    def update_traffic_route(self, route_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_traffic_route")
        for route in self.traffic_routes:
            if route.get("_id") == route_id:
                route.update(patch)
                return route
        return None

    # ----- Content filtering (v2 DNS) -------------------------------------
    def list_content_filters(self) -> list[UniFiRecord]:
        return self.content_filters

    def update_content_filter(self, filter_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_content_filter")
        for prof in self.content_filters:
            if prof.get("_id") == filter_id:
                prof.update(patch)
                return prof
        return None

    def delete_content_filter(self, filter_id: str) -> bool:
        self._check_failure("delete_content_filter")
        before = len(self.content_filters)
        self.content_filters = [c for c in self.content_filters if c.get("_id") != filter_id]
        return len(self.content_filters) < before

    # ----- Dynamic DNS ----------------------------------------------------
    def list_dynamic_dns(self) -> list[UniFiRecord]:
        return self.dynamic_dns

    def create_dynamic_dns(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_dynamic_dns")
        record: UniFiRecord = {"_id": _uid(), "site_id": SITE_ID, **payload}
        self.dynamic_dns.append(record)
        return record

    def update_dynamic_dns(self, ddns_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_dynamic_dns")
        for entry in self.dynamic_dns:
            if entry.get("_id") == ddns_id:
                entry.update(patch)
                return entry
        return None

    def delete_dynamic_dns(self, ddns_id: str) -> bool:
        self._check_failure("delete_dynamic_dns")
        before = len(self.dynamic_dns)
        self.dynamic_dns = [d for d in self.dynamic_dns if d.get("_id") != ddns_id]
        return len(self.dynamic_dns) < before

    # ----- Port profiles --------------------------------------------------
    def list_port_profiles(self) -> list[UniFiRecord]:
        return self.port_profiles

    def create_port_profile(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_port_profile")
        record: UniFiRecord = {"_id": _uid(), "site_id": SITE_ID, **payload}
        self.port_profiles.append(record)
        return record

    def update_port_profile(self, profile_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_port_profile")
        for profile in self.port_profiles:
            if profile.get("_id") == profile_id:
                profile.update(patch)
                return profile
        return None

    def delete_port_profile(self, profile_id: str) -> bool:
        self._check_failure("delete_port_profile")
        before = len(self.port_profiles)
        self.port_profiles = [p for p in self.port_profiles if p.get("_id") != profile_id]
        return len(self.port_profiles) < before

    # ----- AP groups (read-only) ------------------------------------------
    def list_ap_groups(self) -> list[UniFiRecord]:
        return self.ap_groups

    # ----- Clients --------------------------------------------------------
    def list_clients(self) -> list[UniFiRecord]:
        return self.clients

    def block_client(self, mac: str) -> UniFiRecord | None:
        self._check_failure("block_client")
        for c in self.clients:
            if same_mac(c.get("mac"), mac):
                c["blocked"] = True
                self.audit_log.append({"action": "block_client", "mac": mac, "ts": _ts()})
                return c
        return None

    def unblock_client(self, mac: str) -> UniFiRecord | None:
        self._check_failure("unblock_client")
        for c in self.clients:
            if same_mac(c.get("mac"), mac):
                c["blocked"] = False
                self.audit_log.append({"action": "unblock_client", "mac": mac, "ts": _ts()})
                return c
        return None

    def reconnect_client(self, mac: str) -> bool:
        self._check_failure("reconnect_client")
        for c in self.clients:
            if same_mac(c.get("mac"), mac):
                self.audit_log.append({"action": "reconnect_client", "mac": mac, "ts": _ts()})
                return True
        return False

    def top_talkers(self, limit: int) -> list[UniFiRecord]:
        # Same ranking and projection the real client applies to the
        # controller's rows, so the stub cannot drift from the real shape.
        return shape_top_talkers(self.clients, limit)

    # ----- DHCP leases (static) -------------------------------------------
    def list_dhcp_leases(self) -> list[UniFiRecord]:
        return [u for u in self.dhcp_leases if u.get("use_fixedip")]

    def find_user_by_mac(self, mac: str) -> UniFiRecord | None:
        """Search both existing fixed-IP leases and known clients by MAC.

        Mirrors the real controller's ``/list/user`` superset behavior: any MAC
        the controller has ever seen has a persistent user record.
        """
        for u in self.dhcp_leases:
            if same_mac(u.get("mac"), mac):
                return u
        for c in self.clients:
            if same_mac(c.get("mac"), mac):
                return c
        return None

    def create_dhcp_lease(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_dhcp_lease")
        # The controller refuses POST /rest/user for any MAC it already holds
        # a user record for (issue #124, item 7). The stub used to accept it,
        # which hid that restore_config and provision_homelab_service could
        # not recreate a reservation for a known client on real hardware.
        if self.find_user_by_mac(str(payload.get("mac", ""))) is not None:
            raise UniFiError("UniFi API error 400: api.err.MacUsed")
        record: UniFiRecord = {"_id": _uid(), "use_fixedip": True, **payload}
        self.dhcp_leases.append(record)
        return record

    def update_dhcp_lease(self, user_id: str, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("update_dhcp_lease")
        # Existing fixed-IP record? Patch in place.
        for u in self.dhcp_leases:
            if u.get("_id") == user_id:
                u.update(payload)
                return u
        # Known client being converted to fixed-IP? Promote it.
        for c in self.clients:
            if c.get("_id") == user_id:
                c.update(payload)
                if payload.get("use_fixedip"):
                    self.dhcp_leases.append(c)
                return c
        raise KeyError(f"user_id {user_id} not found")

    def list_user_records(self) -> list[UniFiRecord]:
        """Every user record, the way ``/list/user`` returns them.

        The same superset :meth:`find_user_by_mac` searches, in the same
        order: a MAC that has a reservation record resolves to that record,
        not to its ``/stat/sta`` row, so a batch lookup and a single lookup
        always land on the same ``_id``.
        """
        records: list[UniFiRecord] = list(self.dhcp_leases)
        for c in self.clients:
            if not any(same_mac(r.get("mac"), c.get("mac")) for r in records):
                records.append(c)
        return records

    #: Text fields a partial user update clears by sending ``""``.
    _CLEARABLE_USER_FIELDS: frozenset[str] = frozenset({"name", "note"})

    def update_user(self, user_id: str, patch: dict[str, Any]) -> UniFiRecord:
        """Merge ``patch`` into one user record, as ``PUT /rest/user/{id}`` does.

        A partial update: keys not in ``patch`` are left exactly as stored,
        so a rename here can never switch on ``use_fixedip`` the way
        :meth:`update_dhcp_lease` does. An empty ``name`` or ``note`` removes
        the key from the record, which is what the reference client documents
        the controller doing with an empty value ("removes the name"). The
        stub always removes rather than stores ``""``, so a test can assert a
        clear by the key being absent. An unknown ``user_id`` raises
        :class:`UniFiError`, as a refused PUT does on the real path, not a
        ``KeyError`` the tool would not catch.
        """
        self._check_failure("update_user")
        target = next(
            (r for r in self.list_user_records() if r.get("_id") == user_id),
            None,
        )
        if target is None:
            raise UniFiError(f"user record {user_id} not found")
        for key, value in patch.items():
            if key in self._CLEARABLE_USER_FIELDS and value == "":
                target.pop(key, None)
            else:
                target[key] = value
        return target

    def delete_dhcp_lease(self, lease_id: str) -> bool:
        """Clear the reservation the way the real controller does.

        The real client sends ``PUT /rest/user/{id} {"use_fixedip": false}``
        (a DELETE 404s, issue #124), so the user record survives with the flag
        off. The stub used to drop the record outright, which let the suite
        pass against a wire path that could not work.
        """
        self._check_failure("delete_dhcp_lease")
        for record in self.dhcp_leases:
            if record.get("_id") == lease_id and record.get("use_fixedip"):
                # ``self.dhcp_leases`` is the persistent user-record list
                # (``/list/user``); ``list_dhcp_leases`` filters it by the
                # flag, so flipping the flag hides the reservation and keeps
                # the record, exactly as the controller does.
                record["use_fixedip"] = False
                return True
        return False

    # ----- Port forwarding ------------------------------------------------
    def list_port_forwards(self) -> list[UniFiRecord]:
        return self.port_forwards

    def create_port_forward(self, payload: dict[str, Any]) -> UniFiRecord:
        self._check_failure("create_port_forward")
        record: UniFiRecord = {"_id": _uid(), "enabled": True, **payload}
        self.port_forwards.append(record)
        return record

    def update_port_forward(self, forward_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_port_forward")
        for pf in self.port_forwards:
            if pf.get("_id") == forward_id:
                pf.update(patch)
                return pf
        return None

    def delete_port_forward(self, forward_id: str) -> bool:
        self._check_failure("delete_port_forward")
        before = len(self.port_forwards)
        self.port_forwards = [p for p in self.port_forwards if p.get("_id") != forward_id]
        return len(self.port_forwards) < before

    # ----- Observability --------------------------------------------------
    def list_events(self, limit: int) -> list[UniFiRecord]:
        return self.events[:limit]

    def list_alarms(self, limit: int, archived: bool) -> list[UniFiRecord]:
        filtered = [a for a in self.alarms if a.get("archived", False) == archived]
        return filtered[:limit]

    def ips_rows(self, start_ms: int, end_ms: int) -> tuple[list[UniFiRecord], list[UniFiRecord]]:
        """Raw IPS flow and alert rows inside the window, as the v2 reads return them."""
        self._check_failure("list_threat_detections")
        flows = [f for f in self.ips_flows if start_ms <= int(f.get("time", 0)) <= end_ms]
        alerts = [a for a in self.threat_alerts if start_ms <= int(a.get("timestamp", 0)) <= end_ms]
        return flows, alerts

    def get_site_health(self) -> list[UniFiRecord]:
        return self.health

    def get_wan_status(self) -> UniFiRecord:
        for h in self.health:
            if h.get("subsystem") == "wan":
                return h
        return {"subsystem": "wan", "status": "unknown"}

    def trigger_speedtest(self) -> UniFiRecord:
        self._check_failure("trigger_speedtest")
        # Append a fresh result to the front of the list. Carries both
        # ``xput_upload`` (live controller field name) and ``xput_up``
        # (documented return shape) so callers don't have to branch.
        result = {
            "_id": _uid(),
            "time": _ts() * 1000,
            "xput_up": 1820.5,
            "xput_upload": 1820.5,
            "xput_download": 1985.2,
            "latency": 8,
            "server": {"city": "New York, NY", "provider": "Ubiquiti"},
        }
        self.speedtest_results.insert(0, result)
        # Update WAN health to mirror the new measurement.
        for h in self.health:
            if h.get("subsystem") == "wan":
                h["xput_up"] = result["xput_up"]
                h["xput_down"] = result["xput_download"]
                h["latency"] = result["latency"]
                break
        # The real controller answers the trigger with an acknowledgement, not
        # the measurement (it is not finished yet); read it back with
        # get_speedtest_results.
        return {"started": True}

    def get_speedtest_results(self, limit: int) -> list[UniFiRecord]:
        return shape_speedtest_results(self.speedtest_results, limit)

    # ----- Stats & insights (read-only — Wave C) --------------------------
    def get_system_info(self) -> UniFiRecord:
        return dict(self.sysinfo)

    def get_gateway_record(self) -> UniFiRecord | None:
        for dev in self.devices:
            if dev.get("type") in GATEWAY_TYPES:
                return dev
        return None

    def find_client_by_mac(self, mac: str) -> UniFiRecord | None:
        for client in self.clients:
            if same_mac(client.get("mac"), mac):
                return client
        return None

    def get_client_sessions(self, mac: str, start: int, end: int, limit: int) -> list[UniFiRecord]:
        target = normalize_mac(mac)
        rows = [
            s
            for s in self.sessions
            if start <= s.get("assoc_time", 0) <= end
            and (not target or normalize_mac(s.get("mac")) == target)
        ]
        rows.sort(key=lambda s: s.get("assoc_time", 0), reverse=True)
        return rows[:limit]

    def get_anomalies(self) -> list[UniFiRecord]:
        return self.anomalies

    # ----- Site settings (Threat Management, Honeypot, Teleport) ----------
    def get_setting(self, key: str) -> UniFiRecord:
        """Return the per-key setting record, or ``{}`` if unseeded."""
        record = self.settings.get(key)
        if record is None:
            return {}
        # Return a defensive copy so callers can't mutate seed state directly.
        return dict(record)

    def get_global_network_config(self) -> UniFiRecord:
        """Return a copy of the v2 global network config (read-only here)."""
        return dict(self.global_network_config)

    def set_setting(self, key: str, patch: dict[str, Any]) -> UniFiRecord:
        """Merge ``patch`` onto the per-key setting record.

        Mirrors the real controller's ``POST /set/setting/<key>`` semantics:
        unknown keys auto-materialise; existing keys merge field-by-field.
        """
        self._check_failure("set_setting")
        existing = self.settings.get(key)
        if existing is None:
            existing = {"_id": _uid(), "key": key, "site_id": SITE_ID}
        existing.update(patch)
        self.settings[key] = existing
        return dict(existing)


def make_stub_state() -> StubState:
    """Return a fresh seeded :class:`StubState`.

    Step 3 removed the module-level singleton: each controller in stub mode
    now owns an isolated state instance. Use this helper instead of constructing
    ``StubState()`` directly so future seeding hooks have one entrypoint.
    """
    return StubState()
