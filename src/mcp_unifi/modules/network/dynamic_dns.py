"""Dynamic DNS tools: list, get, create, update, delete.

Dynamic DNS keeps an external DNS hostname pointed at the gateway's current
WAN IP by pushing updates to a DDNS provider. These configs live in the legacy
``/rest/dynamicdns`` collection. Probed live read-only against a UCG-Fiber on
UniFi Network 10.4.57 (2026-06-12): ``GET /rest/dynamicdns`` returns the
standard ``{"meta", "data"}`` envelope (empty on this gateway).

A DDNS record carries:

    ``service``      provider keyword (e.g. ``dyndns``, ``namecheap``,
                     ``cloudflare``, ``noip``, ``custom``)
    ``host_name``    the FQDN to keep updated (e.g. ``home.example.com``)
    ``login``        provider account / username (or zone for some providers)
    ``x_password``   provider password / API token (write-only, redacted back)
    ``server``       custom update-URL host (only for ``service == "custom"``)
    ``interface``    WAN interface whose IP is tracked (e.g. ``"wan"``)
    ``enabled``      bool
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import CREATE, DESTRUCTIVE, READ_ONLY, WRITE_IDEMPOTENT
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules._params import (
    BoundedHostname,
    BoundedSecret,
    BoundedText,
)
from mcp_unifi.modules.network._common import format_json, make_err
from mcp_unifi.modules.network._pending import format_preview_envelope, get_pending_actions
from mcp_unifi.redaction import is_masked_url, redact

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.backends import Backend
    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry
    from mcp_unifi.models import UniFiRecord

logger = logging.getLogger("mcp_unifi.network.dynamic_dns")

#: A reader sees ``server`` with its query values masked. Sent back, the mask
#: would replace the real token on the controller.
_MASKED_SERVER = (
    "server holds a redaction marker, not the real update URL, so nothing was written. "
    "Send the full URL, or leave server out to keep the one the controller has."
)


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    async def _find_ddns(backend: Backend, ddns_id: str) -> UniFiRecord | None:
        entries = await backend.list_dynamic_dns()
        return next((d for d in entries if isinstance(d, dict) and d.get("_id") == ddns_id), None)

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_dynamic_dns", mutates=False, risk="low")
    async def list_dynamic_dns(controller: str = "default") -> str:
        """List Dynamic DNS update configurations on the controller.

        Side effects: None (read-only).

        Returns per config ``_id``, ``service``, ``host_name``, ``login``,
        ``server``, ``interface`` and ``enabled``; ``x_password`` and the query
        values in ``server`` are redacted.

        Example: list_dynamic_dns(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(redact(await backend.list_dynamic_dns()))
        except UniFiError as exc:
            logger.exception("list_dynamic_dns failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_dynamic_dns_details", mutates=False, risk="low")
    async def get_dynamic_dns_details(ddns_id: str, controller: str = "default") -> str:
        """Show one Dynamic DNS config's full record by ``_id``.

        Side effects: None (read-only). Read it before ``update_dynamic_dns``;
        ``x_password`` is redacted.

        Example: get_dynamic_dns_details(ddns_id="65f...")

        Args:
            ddns_id: The ``_id`` from ``list_dynamic_dns``.
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            target = await _find_ddns(backend, ddns_id)
        except UniFiError as exc:
            logger.exception("get_dynamic_dns_details failed", extra={"ddns_id": ddns_id})
            return err(str(exc))
        if target is None:
            return err(f"dynamic DNS config {ddns_id} not found")
        return format_json(redact(target))

    @mcp.tool(annotations=CREATE)
    @audited("create_dynamic_dns", mutates=True, risk="high")
    async def create_dynamic_dns(
        service: str,
        host_name: BoundedHostname,
        login: BoundedText,
        password: BoundedSecret,
        server: BoundedHostname = "",
        interface: str = "wan",
        enabled: bool = True,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Create a Dynamic DNS update configuration.

        Mutates controller state (``dry_run=True`` previews, password redacted):
        the gateway pushes its WAN IP to ``service`` for ``host_name`` from the
        next IP check on.

        Example: create_dynamic_dns(service="namecheap", host_name="home.example.com", login="example.com", password="<token>")

        Args:
            service: Provider keyword (``"dyndns"``, ``"namecheap"``,
                ``"cloudflare"``, ``"noip"`` or ``"custom"``).
            host_name: The FQDN to keep pointed at the WAN IP.
            login: Provider username (the domain, for Namecheap).
            password: Provider password or API token; write-only.
            server: Update-URL host; required only when ``service == "custom"``.
            interface: WAN interface whose IP is tracked. Defaults to ``"wan"``.
            enabled: ``False`` creates the config disabled.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        if service.strip().lower() == "custom" and not server.strip():
            return err("service='custom' requires server (the custom update-URL host)")
        if is_masked_url(server):
            return err(_MASKED_SERVER)
        payload: dict[str, Any] = {
            "service": service,
            "host_name": host_name,
            "login": login,
            "x_password": password,
            "interface": interface,
            "enabled": enabled,
        }
        if server:
            payload["server"] = server
        if dry_run:
            redacted = {**payload, "x_password": "[REDACTED]"}
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_create": {"dynamic_dns": redacted},
                    "summary": (f"Would create dynamic DNS for {host_name!r} via {service}"),
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            return format_json(redact(await backend.create_dynamic_dns(payload)))
        except UniFiError as exc:
            logger.exception("create_dynamic_dns failed", extra={"host_name": host_name})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_dynamic_dns", mutates=True, risk="high")
    async def update_dynamic_dns(
        ddns_id: str,
        updates: dict[str, Any],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Patch fields on an existing Dynamic DNS config.

        Mutates controller state (``dry_run=True`` previews): only the keys in
        ``updates`` change, effective from the next update.

        Example: update_dynamic_dns(ddns_id="65f...", updates={"enabled": False})

        Args:
            ddns_id: The ``_id`` from ``list_dynamic_dns``.
            updates: Partial DDNS record: ``service``, ``host_name``, ``login``,
                ``x_password``, ``server``, ``interface``, ``enabled``.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        if not updates:
            return err("update_dynamic_dns requires a non-empty updates object")
        if is_masked_url(updates.get("server")):
            return err(_MASKED_SERVER)
        try:
            backend = resolve_backend(registry, controller)
            if dry_run:
                # Resolve the target so a dry run reports the same "not
                # found" the real call would, rather than previewing success.
                if await _find_ddns(backend, ddns_id) is None:
                    return err(f"dynamic DNS config {ddns_id} not found")
                redacted = (
                    {**updates, "x_password": "[REDACTED]"} if "x_password" in updates else updates
                )
                return format_json(
                    {
                        "dry_run": True,
                        "controller": controller,
                        "would_update": {"ddns_id": ddns_id, "patch": redacted},
                        "summary": (
                            f"Would update dynamic DNS {ddns_id} ({len(updates)} field(s))"
                        ),
                    }
                )
            updated = await backend.update_dynamic_dns(ddns_id, updates)
            if updated is None:
                return err(f"dynamic DNS config {ddns_id} not found")
            return format_json(redact(updated))
        except UniFiError as exc:
            logger.exception("update_dynamic_dns failed", extra={"ddns_id": ddns_id})
            return err(str(exc))

    @mcp.tool(annotations=DESTRUCTIVE)
    @audited("delete_dynamic_dns", mutates=True, risk="high")
    async def delete_dynamic_dns(
        ddns_id: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Delete a Dynamic DNS config, after the person approves or a token is confirmed.

        Approval: by default (``MCP_UNIFI_APPROVAL=token``) it deletes nothing
        and returns a preview ``token`` for ``confirm_destructive_action``
        (expires in 5 minutes). With ``MCP_UNIFI_APPROVAL=elicit`` the server
        asks the person and deletes in this call only once they approve.
        ``dry_run=True`` returns ``would_delete`` with no token.

        When run: the provider stops getting updates; the hostname goes stale.

        Example: delete_dynamic_dns(ddns_id="65f...")

        Args:
            ddns_id: The ``_id`` from ``list_dynamic_dns``.
            controller: Name of the UniFi controller to target.
            dry_run: True returns ``would_delete`` only, with no token.
        """
        try:
            backend = resolve_backend(registry, controller)
            target = await _find_ddns(backend, ddns_id)
        except UniFiError as exc:
            logger.exception("delete_dynamic_dns preview lookup failed", extra={"ddns_id": ddns_id})
            return err(str(exc))
        if target is None:
            return err(f"dynamic DNS config {ddns_id} not found")

        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_delete": {"ddns_id": ddns_id},
                    "summary": f"Would delete dynamic DNS {ddns_id}",
                }
            )

        resource = {
            "_id": ddns_id,
            "host_name": target.get("host_name"),
            "service": target.get("service"),
        }

        async def _execute() -> str:
            try:
                ok = await backend.delete_dynamic_dns(ddns_id)
                return format_json({"deleted": ok, "ddns_id": ddns_id})
            except UniFiError as exc:
                logger.exception("delete_dynamic_dns failed", extra={"ddns_id": ddns_id})
                return err(str(exc))

        pending = get_pending_actions().put(
            action="delete_dynamic_dns",
            controller=controller,
            resource=resource,
            executor=_execute,
        )
        return format_preview_envelope(pending)


__all__ = ["register"]
