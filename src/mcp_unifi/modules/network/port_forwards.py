"""Port forward (DNAT) tools: list, create, update, delete."""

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
)
from mcp_unifi.modules.network._common import format_json, make_err
from mcp_unifi.modules.network._pending import format_preview_envelope, get_pending_actions
from mcp_unifi.modules.network._verify import verified_update

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry

logger = logging.getLogger("mcp_unifi.network.port_forwards")


def _port_spec_error(field: str, value: str) -> str | None:
    """Explain why ``value`` is not a port spec, or return ``None``.

    Accepts a single port (``"443"``), a range (``"8000-8010"``) and a comma
    list of either. Each port must be 1-65535 and a range must not run
    backwards. Anything else (``"0"``, ``"70000"``, ``"http"``) can only be
    refused by the controller after the fact, or not at all.
    """
    for part in str(value).split(","):
        bounds = part.strip().split("-")
        if len(bounds) > 2 or not all(b.strip().isdigit() for b in bounds):
            return f"{field} {value!r} is not a port, a range like 8000-8010, or a list of those"
        numbers = [int(b) for b in bounds]
        if not all(1 <= n <= 65535 for n in numbers):
            return f"{field} {value!r} is outside 1-65535"
        if numbers[0] > numbers[-1]:
            return f"{field} {value!r} is a range that runs backwards"
    return None


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_port_forwards", mutates=False, risk="low")
    async def list_port_forwards(controller: str = "default") -> str:
        """List every port-forward (DNAT) rule on the controller.

        Side effects: None (read-only).

        Returns per forward ``_id``, ``name``, ``enabled``, ``proto``, ``src``,
        ``fwd``, ``fwd_port`` and ``dst_port``.

        Example: list_port_forwards(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_port_forwards())
        except UniFiError as exc:
            logger.exception("list_port_forwards failed")
            return err(str(exc))

    @mcp.tool(annotations=CREATE)
    @audited("create_port_forward", mutates=True, risk="high")
    async def create_port_forward(
        name: BoundedName,
        fwd: str,
        fwd_port: str,
        dst_port: str,
        proto: str = "tcp",
        src: str = "any",
        enabled: bool = True,
        log: bool = False,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Create a port-forward (DNAT) rule on the WAN.

        Mutates controller state (``dry_run=True`` previews): exposes the internal
        ``fwd:fwd_port`` to the public internet on ``dst_port`` (limited by
        ``src``), from the next inbound packet.

        Example: create_port_forward(name="plex", fwd="10.50.0.10", fwd_port="32400", dst_port="32400", proto="tcp")

        Args:
            name: Display name for the rule.
            fwd: Internal IP to forward to.
            fwd_port: Internal port or range (``"8000-8010"``), each 1-65535.
            dst_port: WAN port or range to listen on.
            proto: ``"tcp"``, ``"udp"``, or ``"tcp_udp"``.
            src: Source restriction: ``"any"`` (default) or a CIDR.
            enabled: ``True`` enables the rule immediately.
            log: ``True`` logs forwarded packets.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        try:
            ipaddress.ip_address(fwd.strip())
        except ValueError:
            return err(f"fwd {fwd!r} is not an IP address")
        for field, value in (("fwd_port", fwd_port), ("dst_port", dst_port)):
            problem = _port_spec_error(field, value)
            if problem:
                return err(problem)
        payload: dict[str, Any] = {
            "name": name,
            "fwd": fwd,
            "fwd_port": fwd_port,
            "dst_port": dst_port,
            "proto": proto,
            "src": src,
            "enabled": enabled,
            "log": log,
        }
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_create": {"port_forward": payload},
                    "summary": (f"Would forward WAN:{dst_port} -> {fwd}:{fwd_port} ({proto})"),
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.create_port_forward(payload))
        except UniFiError as exc:
            logger.exception("create_port_forward failed", extra={"forward_name": name})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_port_forward", mutates=True, risk="high")
    async def update_port_forward(
        forward_id: str,
        updates: dict[str, Any],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Patch fields on an existing port-forward rule.

        Mutates controller state (``dry_run=True`` previews): only the keys in
        ``updates`` change, from the next inbound packet.

        Verified write: the rule is re-read and the response carries a
        ``verification`` block (``persisted_fields``, ``unchanged_fields``,
        ``dropped_fields``, ``coerced_fields``, ``unverifiable_fields``).
        ``verified: false`` with ``mutation_applied: true`` means the controller
        accepted but did not store the change exactly: not a rollback, and the
        rule may be half changed. Re-check before assuming a port is closed.

        Example: update_port_forward(forward_id="65f...", updates={"enabled": False})

        Args:
            forward_id: The ``_id`` from ``list_port_forwards``.
            updates: Partial record: ``enabled``, ``fwd_port``, ``dst_port``,
                ``proto``, ``src``, ``fwd``, ``name``.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        try:
            backend = resolve_backend(registry, controller)
            if dry_run:
                # Resolve the target so a dry run reports the same "not
                # found" the real call would, rather than previewing success.
                forwards = await backend.list_port_forwards()
                if not any(isinstance(f, dict) and f.get("_id") == forward_id for f in forwards):
                    return err(f"port forward {forward_id} not found")
                return format_json(
                    {
                        "dry_run": True,
                        "controller": controller,
                        "would_update": {"forward_id": forward_id, "patch": updates},
                        "summary": (
                            f"Would update port forward {forward_id} ({len(updates)} field(s))"
                        ),
                    }
                )
            outcome = await verified_update(
                lister=backend.list_port_forwards,
                updater=lambda: backend.update_port_forward(forward_id, updates),
                record_id=forward_id,
                updates=updates,
            )
            if outcome is None:
                return err(f"port forward {forward_id} not found")
            record, verification = outcome
            return format_json(
                {
                    "forward_id": forward_id,
                    "verification": verification,
                    "port_forward": record,
                }
            )
        except UniFiError as exc:
            logger.exception("update_port_forward failed", extra={"forward_id": forward_id})
            return err(str(exc))

    @mcp.tool(annotations=DESTRUCTIVE)
    @audited("delete_port_forward", mutates=True, risk="high")
    async def delete_port_forward(
        forward_id: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Delete a port-forward (DNAT) rule, after the person approves or a token is confirmed.

        Approval: by default (``MCP_UNIFI_APPROVAL=token``) it deletes nothing
        and returns a preview ``token`` for ``confirm_destructive_action``
        (expires in 5 minutes). With ``MCP_UNIFI_APPROVAL=elicit`` the server
        asks the person and deletes in this call only once they approve.
        ``dry_run=True`` returns ``would_delete`` with no token.

        When run: the service stops being reachable from the WAN at once.

        Example: delete_port_forward(forward_id="65f...")

        Args:
            forward_id: The ``_id`` from ``list_port_forwards``.
            controller: Name of the UniFi controller to target.
            dry_run: True returns ``would_delete`` only, with no token.
        """
        try:
            backend = resolve_backend(registry, controller)
            forwards = await backend.list_port_forwards()
        except UniFiError as exc:
            logger.exception(
                "delete_port_forward preview lookup failed", extra={"forward_id": forward_id}
            )
            return err(str(exc))

        target = next(
            (f for f in forwards if isinstance(f, dict) and f.get("_id") == forward_id), None
        )
        if target is None:
            return err(f"port forward {forward_id} not found")

        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_delete": {"forward_id": forward_id},
                    "summary": f"Would delete port forward {forward_id}",
                }
            )

        resource = {
            "_id": forward_id,
            "name": target.get("name"),
            "fwd": target.get("fwd"),
            "fwd_port": target.get("fwd_port"),
            "dst_port": target.get("dst_port"),
            "proto": target.get("proto"),
        }

        async def _execute() -> str:
            try:
                ok = await backend.delete_port_forward(forward_id)
                return format_json({"deleted": ok, "forward_id": forward_id})
            except UniFiError as exc:
                logger.exception("delete_port_forward failed", extra={"forward_id": forward_id})
                return err(str(exc))

        pending = get_pending_actions().put(
            action="delete_port_forward",
            controller=controller,
            resource=resource,
            executor=_execute,
        )
        return format_preview_envelope(pending)
