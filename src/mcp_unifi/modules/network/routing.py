"""Static routing tools: list, get, create, update, delete.

Static (next-hop) routes live in the legacy ``/rest/routing`` collection.
Probed live read-only against a UCG-Fiber on UniFi Network 10.4.57
(2026-06-12): ``GET /rest/routing`` returns the standard ``{"meta", "data"}``
envelope (empty on a fresh gateway). A static route carries:

    ``name``                     display name
    ``type``                     ``"static-route"``
    ``static-route_network``     destination CIDR (e.g. ``"10.99.0.0/24"``)
    ``static-route_nexthop``     next-hop gateway IP
    ``static-route_distance``    administrative distance (lower = preferred)
    ``static-route_type``        ``"nexthop-route"`` (vs interface-route)
    ``enabled``                  bool

These are distinct from **traffic routes** (policy-based routing on the v2
surface, see ``traffic.py``): static routes are classic destination-based
next-hop routing.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import CREATE, DESTRUCTIVE, READ_ONLY, WRITE_IDEMPOTENT
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules._params import (
    BoundedName,
    RouteDistance,
)
from mcp_unifi.modules.network._common import format_json, make_err
from mcp_unifi.modules.network._pending import format_preview_envelope, get_pending_actions

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry

logger = logging.getLogger("mcp_unifi.network.routing")


def _route_field_error(key: str, value: Any) -> str | None:
    """Explain why a static-route field value is invalid, or return ``None``.

    Covers the three fields whose shape is unambiguous: the destination is a
    CIDR, the next hop is an IP address, and the administrative distance is
    an integer from 1 to 255. Host bits in the destination are left alone;
    the controller decides whether to mask them.
    """
    if key == "static-route_network":
        try:
            ipaddress.ip_network(str(value), strict=False)
        except ValueError:
            return f"destination {value!r} is not a CIDR (e.g. 10.99.0.0/24)"
    elif key == "static-route_nexthop":
        try:
            ipaddress.ip_address(str(value))
        except ValueError:
            return f"next_hop {value!r} is not an IP address"
    elif key == "static-route_distance":
        # A digit string is left for the controller to coerce; only a value
        # that cannot be a distance at all is refused here.
        number = int(value) if isinstance(value, str) and value.strip().isdigit() else value
        if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= 255:
            return f"distance {value!r} out of range (1-255)"
    return None


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_routes", mutates=False, risk="low")
    async def list_routes(controller: str = "default") -> str:
        """List user-defined static (next-hop) routes on the controller.

        Side effects: None (read-only).

        Returns per route ``_id``, ``name``, ``type``, ``static-route_network``
        (destination), ``static-route_nexthop``, ``static-route_distance`` and
        ``enabled``. The default route is not listed.

        Example: list_routes(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_routes())
        except UniFiError as exc:
            logger.exception("list_routes failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_route_details", mutates=False, risk="low")
    async def get_route_details(route_id: str, controller: str = "default") -> str:
        """Show one static route's full record by ``_id``.

        Side effects: None (read-only). Read it before ``update_route``.

        Example: get_route_details(route_id="65f...")

        Args:
            route_id: The ``_id`` from ``list_routes``.
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            routes = await backend.list_routes()
        except UniFiError as exc:
            logger.exception("get_route_details failed", extra={"route_id": route_id})
            return err(str(exc))
        target = next((r for r in routes if isinstance(r, dict) and r.get("_id") == route_id), None)
        if target is None:
            return err(f"route {route_id} not found")
        return format_json(target)

    @mcp.tool(annotations=CREATE)
    @audited("create_route", mutates=True, risk="high")
    async def create_route(
        name: BoundedName,
        destination: str,
        next_hop: str,
        distance: RouteDistance = 1,
        enabled: bool = True,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Create a static next-hop route.

        Mutates controller state (``dry_run=True`` previews): traffic to
        ``destination`` goes to ``next_hop`` at once. A wrong next hop
        black-holes that prefix; other traffic is unaffected.

        Example: create_route(name="Lab via firewall", destination="10.99.0.0/24", next_hop="192.168.1.254")

        Args:
            name: Display name for the route.
            destination: Destination prefix in CIDR form.
            next_hop: Gateway IP for that prefix, on a directly connected network.
            distance: Administrative distance 1-255; lower wins. Defaults to ``1``.
            enabled: ``False`` creates the route disabled.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        for key, value in (
            ("static-route_network", destination),
            ("static-route_nexthop", next_hop),
            ("static-route_distance", distance),
        ):
            problem = _route_field_error(key, value)
            if problem:
                return err(problem)
        payload: dict[str, Any] = {
            "name": name,
            "type": "static-route",
            "static-route_network": destination,
            "static-route_nexthop": next_hop,
            "static-route_distance": distance,
            "static-route_type": "nexthop-route",
            "enabled": enabled,
        }
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_create": {"route": payload},
                    "summary": (
                        f"Would create static route '{name}' ({destination} via {next_hop})"
                    ),
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.create_route(payload))
        except UniFiError as exc:
            logger.exception("create_route failed", extra={"route_name": name})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_route", mutates=True, risk="high")
    async def update_route(
        route_id: str,
        updates: dict[str, Any],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Patch fields on an existing static route.

        Mutates controller state (``dry_run=True`` previews): only the keys in
        ``updates`` change, effective at once.

        Example: update_route(route_id="65f...", updates={"enabled": False})

        Args:
            route_id: The ``_id`` from ``list_routes``.
            updates: Partial route record: ``name``, ``enabled``,
                ``static-route_network``, ``static-route_nexthop``,
                ``static-route_distance``.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        for key, value in updates.items():
            problem = _route_field_error(key, value)
            if problem:
                return err(problem)
        try:
            backend = resolve_backend(registry, controller)
            if dry_run:
                # Resolve the target so a dry run reports the same "not
                # found" the real call would, rather than previewing success.
                routes = await backend.list_routes()
                if not any(isinstance(r, dict) and r.get("_id") == route_id for r in routes):
                    return err(f"route {route_id} not found")
                return format_json(
                    {
                        "dry_run": True,
                        "controller": controller,
                        "would_update": {"route_id": route_id, "patch": updates},
                        "summary": f"Would update route {route_id} ({len(updates)} field(s))",
                    }
                )
            updated = await backend.update_route(route_id, updates)
            if updated is None:
                return err(f"route {route_id} not found")
            return format_json(updated)
        except UniFiError as exc:
            logger.exception("update_route failed", extra={"route_id": route_id})
            return err(str(exc))

    @mcp.tool(annotations=DESTRUCTIVE)
    @audited("delete_route", mutates=True, risk="high")
    async def delete_route(
        route_id: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Delete a static route, after the person approves or a token is confirmed.

        Approval: by default (``MCP_UNIFI_APPROVAL=token``) it deletes nothing
        and returns a preview ``token`` for ``confirm_destructive_action``
        (expires in 5 minutes). With ``MCP_UNIFI_APPROVAL=elicit`` the server
        asks the person and deletes in this call only once they approve.
        ``dry_run=True`` returns ``would_delete`` with no token.

        When run: traffic to the prefix falls back to the default route.

        Example: delete_route(route_id="65f...")

        Args:
            route_id: The ``_id`` from ``list_routes``.
            controller: Name of the UniFi controller to target.
            dry_run: True returns ``would_delete`` only, with no token.
        """
        try:
            backend = resolve_backend(registry, controller)
            routes = await backend.list_routes()
        except UniFiError as exc:
            logger.exception("delete_route preview lookup failed", extra={"route_id": route_id})
            return err(str(exc))

        target = next((r for r in routes if isinstance(r, dict) and r.get("_id") == route_id), None)
        if target is None:
            return err(f"route {route_id} not found")

        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_delete": {"route_id": route_id},
                    "summary": f"Would delete route {route_id}",
                }
            )

        resource = {
            "_id": route_id,
            "name": target.get("name"),
            "static-route_network": target.get("static-route_network"),
            "static-route_nexthop": target.get("static-route_nexthop"),
        }

        async def _execute() -> str:
            try:
                ok = await backend.delete_route(route_id)
                return format_json({"deleted": ok, "route_id": route_id})
            except UniFiError as exc:
                logger.exception("delete_route failed", extra={"route_id": route_id})
                return err(str(exc))

        pending = get_pending_actions().put(
            action="delete_route",
            controller=controller,
            resource=resource,
            executor=_execute,
        )
        return format_preview_envelope(pending)


__all__ = ["register"]
