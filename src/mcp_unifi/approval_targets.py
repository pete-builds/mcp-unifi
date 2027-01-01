"""What an approval question says an existing record is (ADR 0014, issue #292).

A preview tool resolves its own target before the person is asked. The other
high and critical tools that change an existing record only receive its id, and
a person cannot tell from an id which network or rule it is. For those the gate
reads the record here, before it asks. Nothing in this module writes.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal

from mcp_unifi.clients.zone_policy import find_by_id_or_name
from mcp_unifi.dispatcher import ControllerRegistry, resolve_backend

logger = logging.getLogger("mcp_unifi.approval")


@dataclass(frozen=True)
class RecordTarget:
    """How to find, and name, the record a tool changes."""

    #: The tool argument that names the record.
    argument: str
    #: The backend method that lists records of this type.
    lister: str
    #: The fields that tell a person which record it is. Short ones only: a
    #: long list here could push a change past what one prompt may hold.
    fields: tuple[str, ...]
    module: Literal["network", "protect"] = "network"
    #: The record field that ``argument`` is compared with.
    key: str = "_id"


_NETWORK = RecordTarget("network_id", "list_networks", ("name", "vlan", "ip_subnet"))
_TRAFFIC_RULE = RecordTarget(
    "rule_id", "list_traffic_rules", ("description", "action", "matching_target", "enabled")
)
_TRAFFIC_ROUTE = RecordTarget(
    "route_id", "list_traffic_routes", ("description", "matching_target", "network_id", "enabled")
)
_CAMERA = RecordTarget("camera_id", "list_cameras", ("name", "mac"), module="protect", key="id")

#: Every high or critical tool that names an existing record by id and is not
#: a preview tool. ``tests/test_approval.py`` fails when one is missing.
RECORD_TARGETS: Final[Mapping[str, RecordTarget]] = {
    "update_vlan": _NETWORK,
    "set_lan_ipv6": _NETWORK,
    "update_wlan": RecordTarget("wlan_id", "list_wlans", ("name", "ssid", "enabled")),
    "update_firewall_rule": RecordTarget(
        "rule_id", "list_firewall_rules", ("name", "ruleset", "action", "enabled")
    ),
    "update_firewall_group": RecordTarget(
        "group_id", "list_firewall_groups", ("name", "group_type")
    ),
    "update_firewall_policy": RecordTarget(
        "policy", "list_v1_firewall_policies", ("name", "action", "enabled"), key="id"
    ),
    "update_route": RecordTarget(
        "route_id", "list_routes", ("name", "static-route_network", "static-route_nexthop")
    ),
    "update_traffic_rule": _TRAFFIC_RULE,
    "toggle_traffic_rule": _TRAFFIC_RULE,
    "update_traffic_route": _TRAFFIC_ROUTE,
    "toggle_traffic_route": _TRAFFIC_ROUTE,
    "update_content_filter": RecordTarget("filter_id", "list_content_filters", ("name", "enabled")),
    "update_dynamic_dns": RecordTarget("ddns_id", "list_dynamic_dns", ("host_name", "service")),
    "update_port_profile": RecordTarget(
        "profile_id", "list_port_profiles", ("name", "native_networkconf_id")
    ),
    "update_port_forward": RecordTarget(
        "forward_id", "list_port_forwards", ("name", "fwd", "fwd_port", "dst_port", "proto")
    ),
    "set_camera_recording_mode": _CAMERA,
    "set_camera_privacy_mode": _CAMERA,
    "set_motion_sensitivity": _CAMERA,
    "provision_camera": _CAMERA,
}


async def read_target(
    registry: ControllerRegistry, tool_name: str, arguments: Mapping[str, Any]
) -> dict[str, Any] | None:
    """The record ``tool_name`` is about to change, by its identifying fields.

    ``None`` when the record does not exist, the name is ambiguous or the
    controller did not answer. Never raises: the question is still asked then,
    and says that the record could not be looked up.
    """
    spec = RECORD_TARGETS[tool_name]
    ref = str(arguments.get(spec.argument, ""))
    controller = str(arguments.get("controller", "default"))
    try:
        backend = resolve_backend(registry, controller, spec.module)
        records = await getattr(backend, spec.lister)()
        if spec.argument == "policy":
            # The one tool that also takes a name, matched as the tool matches it.
            matches = find_by_id_or_name(records, ref, refuse_lookalikes=True)
        else:
            matches = [r for r in records if isinstance(r, dict) and r.get(spec.key) == ref]
    except Exception:
        logger.exception("the record to approve could not be read", extra={"tool": tool_name})
        return None
    if len(matches) != 1:
        return None
    record = matches[0]
    shown = {name: record[name] for name in spec.fields if record.get(name) not in (None, "")}
    return {spec.key: record.get(spec.key), **shown}


__all__ = ["RECORD_TARGETS", "RecordTarget", "read_target"]
