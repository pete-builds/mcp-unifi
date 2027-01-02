"""What an approval question says an existing record is (ADR 0014, issue #292).

A preview tool resolves its own target before the person is asked. The other
high and critical tools that change an existing record only receive its id, and
a person cannot tell from an id which network or rule it is. For those the gate
reads the record here, before it asks. Nothing in this module writes.

The yes covers the record that was shown. A tool that also takes a name looks it
up again when it runs, so the gate passes the shown id along
(:func:`bound_to`) and the tool refuses any other record.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal, cast

import anyio

from mcp_unifi.clients.zone_policy import find_by_id_or_name
from mcp_unifi.dispatcher import ControllerRegistry, resolve_backend
from mcp_unifi.untrusted import TRUNCATION_MARKER

if TYPE_CHECKING:
    from mcp_unifi.backends import Backend

logger = logging.getLogger("mcp_unifi.approval")

#: How long the lookup may take before the question is asked without it.
LOOKUP_TIMEOUT_SECONDS: Final = 10.0

#: Longest text shown for one field of the record. Real names are far shorter.
MAX_SHOWN_CHARS: Final = 120

#: Id of the record the person was shown, while the approved call runs.
_BOUND_ID: ContextVar[str | None] = ContextVar("mcp_unifi_approved_record", default=None)


@contextmanager
def bound_to(record_id: str | None) -> Iterator[None]:
    """Tie the run inside the block to the record the person was shown."""
    reset = _BOUND_ID.set(record_id)
    try:
        yield
    finally:
        _BOUND_ID.reset(reset)


def bound_record_id() -> str | None:
    """The approved record's id, or ``None`` outside an approved run."""
    return _BOUND_ID.get()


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
    #: The record fields that hold its id. ``argument`` may equal any of them.
    keys: tuple[str, ...] = ("_id",)
    #: True when ``argument`` may also be the record's name.
    by_name: bool = False


_NETWORK = RecordTarget("network_id", "list_networks", ("name", "vlan", "ip_subnet"))
_TRAFFIC_RULE = RecordTarget(
    "rule_id", "list_traffic_rules", ("description", "action", "matching_target", "enabled")
)
_TRAFFIC_ROUTE = RecordTarget(
    "route_id", "list_traffic_routes", ("description", "matching_target", "network_id", "enabled")
)
_CAMERA = RecordTarget(
    "camera_id", "list_cameras", ("name", "mac"), module="protect", keys=("id", "_id")
)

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
        "policy",
        "list_v1_firewall_policies",
        ("name", "action", "enabled"),
        keys=("id",),
        by_name=True,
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


def _shorten(value: Any) -> Any:
    """Cut a long text and say so, so that it cannot push the change off the prompt."""
    if not isinstance(value, str) or len(value) <= MAX_SHOWN_CHARS:
        return value
    return value[:MAX_SHOWN_CHARS] + TRUNCATION_MARKER.format(length=len(value))


class TargetLookupError(Exception):
    """The controller could not be asked for its records."""


class TargetUnavailableError(TargetLookupError):
    """The tool cannot run on this site at all; the text says what to do instead."""


async def read_target(
    registry: ControllerRegistry, tool_name: str, arguments: Mapping[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    """The id of the record ``tool_name`` is about to change, and what to show of it.

    ``None`` when the record does not exist, the name is ambiguous, or the
    record found by name has no id to approve it by.

    Raises:
        TargetUnavailableError: the site's setup rules the tool out.
        TargetLookupError: the lookup failed, or took longer than
            :data:`LOOKUP_TIMEOUT_SECONDS`.
    """
    # Imported here: that module reads the approved id from this one.
    from mcp_unifi.modules.network.firewall_policies import PolicyLookupError, require_zone_based

    spec = RECORD_TARGETS[tool_name]
    ref = str(arguments.get(spec.argument, ""))
    controller = str(arguments.get("controller", "default"))
    try:
        backend = resolve_backend(registry, controller, spec.module)
        with anyio.fail_after(LOOKUP_TIMEOUT_SECONDS):
            if spec.lister == "list_v1_firewall_policies":
                # The tool's own first check, and its own words for the reason.
                await require_zone_based(cast("Backend", backend))
            records = await getattr(backend, spec.lister)()
        if spec.by_name:
            # Matched exactly as the tool matches it.
            matches = find_by_id_or_name(records, ref, refuse_lookalikes=True)
        else:
            matches = [
                r for r in records if isinstance(r, dict) and ref in [r.get(k) for k in spec.keys]
            ]
    except PolicyLookupError as exc:
        raise TargetUnavailableError(str(exc)) from exc
    except Exception as exc:
        logger.exception("the record to approve could not be read", extra={"tool": tool_name})
        raise TargetLookupError(tool_name) from exc
    if len(matches) != 1:
        return None
    record = matches[0]
    record_id = record.get(spec.keys[0]) if spec.by_name else ref
    if not isinstance(record_id, str) or not record_id:
        return None
    shown = {n: _shorten(record[n]) for n in spec.fields if record.get(n) not in (None, "")}
    return record_id, {"id": record_id, **shown}


__all__ = [
    "RECORD_TARGETS",
    "RecordTarget",
    "TargetLookupError",
    "TargetUnavailableError",
    "bound_record_id",
    "bound_to",
    "read_target",
]
