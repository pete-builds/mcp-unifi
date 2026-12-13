"""Traffic-policy tools: v2 traffic rules and traffic routes.

These live on the UniFi **v2** controller surface
(``/proxy/network/v2/api/site/<site>/trafficrules`` and ``.../trafficroutes``),
which returns a bare JSON list rather than the legacy ``{"meta", "data"}``
envelope. Probed live read-only against a UCG-Fiber on UniFi Network 10.4.57
(2026-06-12): both endpoints answer HTTP 200 with an empty list on a fresh
gateway.

* **Traffic rules** are the modern app/domain/IP-based allow/block policies
  (the "Traffic Rules" page in the UniFi UI). A rule carries an ``action``
  (``BLOCK``/``ALLOW``), a ``matching_target``, target devices, and an
  ``enabled`` flag.
* **Traffic routes** are policy-based routing (the "Traffic Routes" page):
  send traffic matching a target (domain/IP/region) out a specific interface
  or VPN, with an optional ``kill_switch_enabled`` that drops the traffic if
  the route's interface is down.

The v2 PUT replaces the whole object, so ``update_*`` and ``toggle_*`` here
read the current record first, merge the change, and PUT the full result
(strict read-modify-write) to avoid dropping untouched fields.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import CREATE, READ_ONLY, WRITE_IDEMPOTENT
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules.network._common import format_json, make_err

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.backends import Backend
    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry
    from mcp_unifi.models import UniFiRecord

logger = logging.getLogger("mcp_unifi.network.traffic")


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    async def _find_traffic_rule(backend: Backend, rule_id: str) -> UniFiRecord | None:
        rules = await backend.list_traffic_rules()
        return next((r for r in rules if isinstance(r, dict) and r.get("_id") == rule_id), None)

    async def _find_traffic_route(backend: Backend, route_id: str) -> UniFiRecord | None:
        routes = await backend.list_traffic_routes()
        return next((r for r in routes if isinstance(r, dict) and r.get("_id") == route_id), None)

    # ------------------------------------------------------------------
    # Traffic rules
    # ------------------------------------------------------------------

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_traffic_rules", mutates=False, risk="low")
    async def list_traffic_rules(controller: str = "default") -> str:
        """List v2 traffic rules (app/domain/IP-based allow & block policies).

        Side effects: None (read-only).

        Returns per rule ``_id``, ``action`` (``BLOCK``, ``ALLOW``),
        ``matching_target``, ``target_devices`` and ``enabled``.

        Example: list_traffic_rules(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_traffic_rules())
        except UniFiError as exc:
            logger.exception("list_traffic_rules failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_traffic_rule_details", mutates=False, risk="low")
    async def get_traffic_rule_details(rule_id: str, controller: str = "default") -> str:
        """Show one traffic rule's full record by ``_id``.

        Side effects: None (read-only). Read it before ``update_traffic_rule`` or
        ``toggle_traffic_rule``.

        Example: get_traffic_rule_details(rule_id="65f...")

        Args:
            rule_id: The ``_id`` from ``list_traffic_rules``.
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            target = await _find_traffic_rule(backend, rule_id)
        except UniFiError as exc:
            logger.exception("get_traffic_rule_details failed", extra={"rule_id": rule_id})
            return err(str(exc))
        if target is None:
            return err(f"traffic rule {rule_id} not found")
        return format_json(target)

    @mcp.tool(annotations=CREATE)
    @audited("create_traffic_rule", mutates=True, risk="high")
    async def create_traffic_rule(
        rule: dict[str, Any],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Create a v2 traffic rule from a full rule object.

        Mutates controller state (``dry_run=True`` previews): the rule applies to
        matching traffic at once. The schema varies by controller version; copy
        the shape of a similar rule from ``get_traffic_rule_details``.

        Example: create_traffic_rule(rule={"action": "BLOCK", "matching_target": "INTERNET", "target_devices": [], "enabled": True})

        Args:
            rule: The full rule: ``action`` (``"BLOCK"``, ``"ALLOW"``),
                ``matching_target`` (``"INTERNET"``, ``"DOMAIN"``, ``"IP"``,
                ``"REGION"`` ...), ``target_devices``, ``enabled``, and the
                target's fields (``domains``, ``ip_addresses``, ``app_ids``,
                ``regions``).
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        if not rule:
            return err("create_traffic_rule requires a non-empty rule object")
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_create": {"traffic_rule": rule},
                    "summary": (
                        f"Would create traffic rule "
                        f"({rule.get('action', '?')} {rule.get('matching_target', '?')})"
                    ),
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.create_traffic_rule(rule))
        except UniFiError as exc:
            logger.exception("create_traffic_rule failed")
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_traffic_rule", mutates=True, risk="high")
    async def update_traffic_rule(
        rule_id: str,
        updates: dict[str, Any],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Patch fields on an existing traffic rule (read-modify-write).

        Mutates controller state (``dry_run=True`` previews): only the keys in
        ``updates`` change; the rest is read and kept. Effective at once.

        Example: update_traffic_rule(rule_id="65f...", updates={"action": "ALLOW"})

        Args:
            rule_id: The ``_id`` from ``list_traffic_rules``.
            updates: Partial rule to merge: ``action``, ``matching_target``,
                ``target_devices``, ``enabled``, target fields.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        try:
            backend = resolve_backend(registry, controller)
            existing = await _find_traffic_rule(backend, rule_id)
        except UniFiError as exc:
            logger.exception("update_traffic_rule lookup failed", extra={"rule_id": rule_id})
            return err(str(exc))
        if existing is None:
            return err(f"traffic rule {rule_id} not found")
        merged = {**existing, **updates}
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_update": {"rule_id": rule_id, "patch": updates},
                    "summary": (f"Would update traffic rule {rule_id} ({len(updates)} field(s))"),
                }
            )
        try:
            updated = await backend.update_traffic_rule(rule_id, merged)
            if updated is None:
                return err(f"traffic rule {rule_id} not found")
            return format_json(updated)
        except UniFiError as exc:
            logger.exception("update_traffic_rule failed", extra={"rule_id": rule_id})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("toggle_traffic_rule", mutates=True, risk="high")
    async def toggle_traffic_rule(
        rule_id: str,
        enabled: bool,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Enable or disable a traffic rule without editing its other fields.

        Mutates controller state (``dry_run=True`` previews): only ``enabled``
        changes, at once: a disabled BLOCK rule stops blocking, and a disabled
        ALLOW rule stops allowing.

        Example: toggle_traffic_rule(rule_id="65f...", enabled=False)

        Args:
            rule_id: The ``_id`` from ``list_traffic_rules``.
            enabled: ``True`` enables the rule, ``False`` disables it.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        try:
            backend = resolve_backend(registry, controller)
            existing = await _find_traffic_rule(backend, rule_id)
        except UniFiError as exc:
            logger.exception("toggle_traffic_rule lookup failed", extra={"rule_id": rule_id})
            return err(str(exc))
        if existing is None:
            return err(f"traffic rule {rule_id} not found")
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_update": {
                        "rule_id": rule_id,
                        "before": {"enabled": existing.get("enabled")},
                        "after": {"enabled": enabled},
                    },
                    "summary": (
                        f"Would {'enable' if enabled else 'disable'} traffic rule {rule_id}"
                    ),
                }
            )
        merged = {**existing, "enabled": enabled}
        try:
            updated = await backend.update_traffic_rule(rule_id, merged)
            if updated is None:
                return err(f"traffic rule {rule_id} not found")
            return format_json(updated)
        except UniFiError as exc:
            logger.exception("toggle_traffic_rule failed", extra={"rule_id": rule_id})
            return err(str(exc))

    # ------------------------------------------------------------------
    # Traffic routes (policy-based routing)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_traffic_routes", mutates=False, risk="low")
    async def list_traffic_routes(controller: str = "default") -> str:
        """List v2 traffic routes (policy-based routing, e.g. VPN-client routes).

        Side effects: None (read-only).

        Returns per route ``_id``, ``matching_target``, ``next_hop`` /
        ``network_id`` (where matched traffic goes), ``kill_switch_enabled`` and
        ``enabled``.

        Example: list_traffic_routes(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_traffic_routes())
        except UniFiError as exc:
            logger.exception("list_traffic_routes failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_traffic_route_details", mutates=False, risk="low")
    async def get_traffic_route_details(route_id: str, controller: str = "default") -> str:
        """Show one traffic route's full record by ``_id``.

        Side effects: None (read-only). Read it before ``update_traffic_route``
        or ``toggle_traffic_route``.

        Example: get_traffic_route_details(route_id="65f...")

        Args:
            route_id: The ``_id`` from ``list_traffic_routes``.
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            target = await _find_traffic_route(backend, route_id)
        except UniFiError as exc:
            logger.exception("get_traffic_route_details failed", extra={"route_id": route_id})
            return err(str(exc))
        if target is None:
            return err(f"traffic route {route_id} not found")
        return format_json(target)

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_traffic_route", mutates=True, risk="high")
    async def update_traffic_route(
        route_id: str,
        updates: dict[str, Any] | None = None,
        kill_switch_enabled: bool | None = None,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Patch fields on an existing traffic route (read-modify-write).

        Mutates controller state (``dry_run=True`` previews): only the keys you
        pass change, at once. It can change where matched traffic goes, and with
        ``kill_switch_enabled`` whether it is dropped when that interface is down.

        Example: update_traffic_route(route_id="65f...", kill_switch_enabled=True)

        Args:
            route_id: The ``_id`` from ``list_traffic_routes``.
            updates: Partial route to merge: ``matching_target``, ``domains``,
                ``ip_addresses``, ``next_hop``, ``network_id``, ``enabled``.
            kill_switch_enabled: Set the kill switch; wins over the same key
                in ``updates``. ``None`` (default) leaves it.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        patch: dict[str, Any] = dict(updates) if updates else {}
        if kill_switch_enabled is not None:
            patch["kill_switch_enabled"] = kill_switch_enabled
        if not patch:
            return err("update_traffic_route requires at least one of updates, kill_switch_enabled")
        try:
            backend = resolve_backend(registry, controller)
            existing = await _find_traffic_route(backend, route_id)
        except UniFiError as exc:
            logger.exception("update_traffic_route lookup failed", extra={"route_id": route_id})
            return err(str(exc))
        if existing is None:
            return err(f"traffic route {route_id} not found")
        merged = {**existing, **patch}
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_update": {"route_id": route_id, "patch": patch},
                    "summary": (f"Would update traffic route {route_id} ({len(patch)} field(s))"),
                }
            )
        try:
            updated = await backend.update_traffic_route(route_id, merged)
            if updated is None:
                return err(f"traffic route {route_id} not found")
            return format_json(updated)
        except UniFiError as exc:
            logger.exception("update_traffic_route failed", extra={"route_id": route_id})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("toggle_traffic_route", mutates=True, risk="high")
    async def toggle_traffic_route(
        route_id: str,
        enabled: bool,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Enable or disable a traffic route without editing its other fields.

        Mutates controller state (``dry_run=True`` previews): only ``enabled``
        changes, at once; a disabled route's traffic follows the default route.

        Example: toggle_traffic_route(route_id="65f...", enabled=False)

        Args:
            route_id: The ``_id`` from ``list_traffic_routes``.
            enabled: ``True`` enables the route, ``False`` disables it.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        try:
            backend = resolve_backend(registry, controller)
            existing = await _find_traffic_route(backend, route_id)
        except UniFiError as exc:
            logger.exception("toggle_traffic_route lookup failed", extra={"route_id": route_id})
            return err(str(exc))
        if existing is None:
            return err(f"traffic route {route_id} not found")
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_update": {
                        "route_id": route_id,
                        "before": {"enabled": existing.get("enabled")},
                        "after": {"enabled": enabled},
                    },
                    "summary": (
                        f"Would {'enable' if enabled else 'disable'} traffic route {route_id}"
                    ),
                }
            )
        merged = {**existing, "enabled": enabled}
        try:
            updated = await backend.update_traffic_route(route_id, merged)
            if updated is None:
                return err(f"traffic route {route_id} not found")
            return format_json(updated)
        except UniFiError as exc:
            logger.exception("toggle_traffic_route failed", extra={"route_id": route_id})
            return err(str(exc))


__all__ = ["register"]
