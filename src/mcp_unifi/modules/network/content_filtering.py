"""DNS content-filtering tools: list, get, update, delete.

Content-filtering profiles are the UniFi "DNS Content Filtering" feature
(category blocking, safe-search enforcement, and per-client/per-network
filtering). They live on the v2 controller surface
(``/proxy/network/v2/api/site/<site>/content-filtering``), which returns a
**bare** JSON list rather than the legacy ``{"meta", "data"}`` envelope.
Probed live read-only against a UCG-Fiber on UniFi Network 10.4.57
(2026-06-12): ``GET .../content-filtering`` answers HTTP 200 with one
populated profile.

A profile carries:

    ``name``           display name
    ``enabled``        bool
    ``categories``     blocked DNS-category enum list (e.g. ``ADVERTISEMENT``)
    ``allow_list``     per-domain allow overrides
    ``block_list``     per-domain block overrides
    ``client_macs``    client MACs the profile applies to
    ``network_ids``    networks the profile applies to
    ``safe_search``    safe-search enforcement targets
    ``schedule``       a ``{"mode": "ALWAYS"|...}`` block

The v2 PUT replaces the whole object, so ``update_content_filter`` reads the
current record first, merges the change, and PUTs the full result (strict
read-modify-write) to avoid dropping untouched fields.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import DESTRUCTIVE, READ_ONLY, WRITE_IDEMPOTENT
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules.network._common import format_json, make_err
from mcp_unifi.modules.network._pending import format_preview_envelope, get_pending_actions

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.backends import Backend
    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry
    from mcp_unifi.models import UniFiRecord

logger = logging.getLogger("mcp_unifi.network.content_filtering")


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    async def _find_filter(backend: Backend, filter_id: str) -> UniFiRecord | None:
        profiles = await backend.list_content_filters()
        return next(
            (p for p in profiles if isinstance(p, dict) and p.get("_id") == filter_id), None
        )

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_content_filters", mutates=False, risk="low")
    async def list_content_filters(controller: str = "default") -> str:
        """List DNS content-filtering profiles (category blocking, safe-search).

        Side effects: None (read-only).

        Returns per profile ``_id``, ``name``, ``enabled``, ``categories``,
        ``allow_list``, ``block_list``, ``client_macs`` and ``network_ids`` (its
        scope), ``safe_search`` and ``schedule``.

        Example: list_content_filters(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_content_filters())
        except UniFiError as exc:
            logger.exception("list_content_filters failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_content_filter_details", mutates=False, risk="low")
    async def get_content_filter_details(filter_id: str, controller: str = "default") -> str:
        """Show one content-filtering profile's full record by ``_id``.

        Side effects: None (read-only). Read it before ``update_content_filter``.

        Example: get_content_filter_details(filter_id="65f...")

        Args:
            filter_id: The ``_id`` from ``list_content_filters``.
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            target = await _find_filter(backend, filter_id)
        except UniFiError as exc:
            logger.exception("get_content_filter_details failed", extra={"filter_id": filter_id})
            return err(str(exc))
        if target is None:
            return err(f"content filter {filter_id} not found")
        return format_json(target)

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_content_filter", mutates=True, risk="high")
    async def update_content_filter(
        filter_id: str,
        updates: dict[str, Any],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Patch fields on an existing content-filtering profile (read-modify-write).

        Mutates controller state (``dry_run=True`` previews):
        - Only the keys in ``updates`` change; the rest is read and kept.
        - List fields (``categories``, ``allow_list``, ``block_list``,
          ``client_macs``, ``network_ids``, ``safe_search``) are REPLACED, not
          appended: pass the full list. Read it first with
          ``get_content_filter_details``.
        - DNS filtering for in-scope clients changes immediately.

        Example: update_content_filter(filter_id="65f...", updates={"enabled": False})

        Args:
            filter_id: The ``_id`` from ``list_content_filters``.
            updates: Partial profile record to merge: ``name``, ``enabled``,
                ``categories``, ``allow_list``, ``block_list``, ``client_macs``,
                ``network_ids``, ``safe_search``, ``schedule``.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        if not updates:
            return err("update_content_filter requires a non-empty updates object")
        try:
            backend = resolve_backend(registry, controller)
            existing = await _find_filter(backend, filter_id)
        except UniFiError as exc:
            logger.exception("update_content_filter lookup failed", extra={"filter_id": filter_id})
            return err(str(exc))
        if existing is None:
            return err(f"content filter {filter_id} not found")
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_update": {"filter_id": filter_id, "patch": updates},
                    "summary": (
                        f"Would update content filter {existing.get('name')!r} "
                        f"({len(updates)} field(s))"
                    ),
                }
            )
        merged = {**existing, **updates}
        try:
            updated = await backend.update_content_filter(filter_id, merged)
            if updated is None:
                return err(f"content filter {filter_id} not found")
            return format_json(updated)
        except UniFiError as exc:
            logger.exception("update_content_filter failed", extra={"filter_id": filter_id})
            return err(str(exc))

    @mcp.tool(annotations=DESTRUCTIVE)
    @audited("delete_content_filter", mutates=True, risk="high")
    async def delete_content_filter(
        filter_id: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Delete a content-filtering profile, after the person approves or a token is confirmed.

        Approval: by default (``MCP_UNIFI_APPROVAL=token``) it deletes nothing
        and returns a preview ``token`` for ``confirm_destructive_action``
        (expires in 5 minutes). With ``MCP_UNIFI_APPROVAL=elicit`` the server
        asks the person and deletes in this call only once they approve.
        ``dry_run=True`` returns ``would_delete`` with no token.

        When run: removes the profile; clients and networks in its scope fall
        back to whatever other profile applies, or none.

        Example: delete_content_filter(filter_id="65f...")

        Args:
            filter_id: The ``_id`` from ``list_content_filters``.
            controller: Name of the UniFi controller to target.
            dry_run: True returns ``would_delete`` only, with no token.
        """
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_delete": {"filter_id": filter_id},
                    "summary": f"Would delete content filter {filter_id}",
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            target = await _find_filter(backend, filter_id)
        except UniFiError as exc:
            logger.exception(
                "delete_content_filter preview lookup failed", extra={"filter_id": filter_id}
            )
            return err(str(exc))
        if target is None:
            return err(f"content filter {filter_id} not found")

        resource = {
            "_id": filter_id,
            "name": target.get("name"),
            "categories": target.get("categories"),
        }

        async def _execute() -> str:
            try:
                ok = await backend.delete_content_filter(filter_id)
                return format_json({"deleted": ok, "filter_id": filter_id})
            except UniFiError as exc:
                logger.exception("delete_content_filter failed", extra={"filter_id": filter_id})
                return err(str(exc))

        pending = get_pending_actions().put(
            action="delete_content_filter",
            controller=controller,
            resource=resource,
            executor=_execute,
        )
        return format_preview_envelope(pending)


__all__ = ["register"]
