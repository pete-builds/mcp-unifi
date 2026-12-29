"""WLAN tools: list, create, update, delete."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import CREATE, DESTRUCTIVE, READ_ONLY, WRITE_IDEMPOTENT
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules._params import (
    BoundedName,
    BoundedSecret,
)
from mcp_unifi.modules.network._common import (
    format_json,
    make_err,
    resolve_default_ap_group,
)
from mcp_unifi.modules.network._pending import format_preview_envelope, get_pending_actions
from mcp_unifi.modules.network._verify import verified_update
from mcp_unifi.redaction import marker_refusal, redact

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry

logger = logging.getLogger("mcp_unifi.network.wlans")


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_wlans", mutates=False, risk="low")
    async def list_wlans(controller: str = "default") -> str:
        """List every WiFi SSID configured on the controller.

        Side effects: None (read-only).

        Returns per WLAN ``_id``, ``name``, ``enabled``, ``security``,
        ``wpa_mode``, ``networkconf_id``, ``is_guest``, ``hide_ssid`` and
        ``wlan_band``. The passphrase is always ``"[REDACTED]"``; no option
        reveals it.

        Example: list_wlans(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            # Redact on the READ path, not just in the audit log. See
            # mcp_unifi.redaction for why this is not optional.
            return format_json(redact(await backend.list_wlans()))
        except UniFiError as exc:
            logger.exception("list_wlans failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_ap_groups", mutates=False, risk="low")
    async def list_ap_groups(controller: str = "default") -> str:
        """List access-point groups configured on the controller.

        Side effects: None (read-only).

        Returns per group ``_id``, ``name``, ``attr_hidden_id`` (``"default"`` on
        the built-in group), ``device_macs`` and ``site_id``. ``create_wlan``
        uses the default group when given no ``ap_group_ids``.

        Example: list_ap_groups(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_ap_groups())
        except UniFiError as exc:
            logger.exception("list_ap_groups failed")
            return err(str(exc))

    @mcp.tool(annotations=CREATE)
    @audited("create_wlan", mutates=True, risk="high")
    async def create_wlan(
        name: BoundedName,
        passphrase: BoundedSecret,
        network_id: str,
        security: str = "wpapsk",
        wpa_mode: str = "wpa2",
        is_guest: bool = False,
        hide_ssid: bool = False,
        wlan_band: str = "both",
        ap_group_ids: list[str] | None = None,
        ap_group_mode: str = "all",
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Create a WiFi SSID bound to an existing network/VLAN.

        Mutates controller state (``dry_run=True`` previews): APs broadcast the
        SSID within seconds. With no ``ap_group_ids`` it goes on the default AP
        group.

        Example: create_wlan(name="iot", passphrase="hunter2hunter2", network_id="65f...")

        Args:
            name: SSID broadcast name.
            passphrase: WPA pre-shared key (8-63 chars); not needed when
                ``security="open"``.
            network_id: ``_id`` of the SSID's network, from ``list_networks``.
            security: ``"wpapsk"`` (default), ``"wpaeap"`` or ``"open"``.
            wpa_mode: ``"wpa2"`` (default) or ``"wpa3"``.
            is_guest: ``True`` isolates clients from each other and the LAN.
            hide_ssid: ``True`` suppresses SSID broadcast.
            wlan_band: ``"2g"``, ``"5g"``, ``"6g"`` or ``"both"`` (default).
            ap_group_ids: AP group ``_id`` values to broadcast on. Empty = the
                default group.
            ap_group_mode: ``"all"`` (default): every AP in those groups.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        try:
            backend = resolve_backend(registry, controller)
        except UniFiError as exc:
            logger.exception("create_wlan failed", extra={"wlan_name": name})
            return err(str(exc))

        resolved_groups: list[str] = list(ap_group_ids) if ap_group_ids else []
        if not resolved_groups:
            try:
                resolved_groups = await resolve_default_ap_group(backend)
            except UniFiError as exc:
                logger.exception("create_wlan failed", extra={"wlan_name": name})
                return err(f"failed to resolve default AP group: {exc}")
            if not resolved_groups:
                return err("no AP groups found on controller; pass ap_group_ids explicitly")

        payload: dict[str, Any] = {
            "name": name,
            "enabled": True,
            "security": security,
            "wpa_mode": wpa_mode,
            "networkconf_id": network_id,
            "is_guest": is_guest,
            "hide_ssid": hide_ssid,
            "wlan_band": wlan_band,
            "ap_group_ids": resolved_groups,
            "ap_group_mode": ap_group_mode,
        }
        if security != "open":
            payload["x_passphrase"] = passphrase
        refusal = marker_refusal(payload)
        if refusal:
            return err(refusal)
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_create": {"wlan": redact(payload)},
                    "summary": f"Would create WLAN '{name}' on network {network_id}",
                }
            )
        try:
            return format_json(redact(await backend.create_wlan(payload)))
        except UniFiError as exc:
            logger.exception("create_wlan failed", extra={"wlan_name": name})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_wlan", mutates=True, risk="high")
    async def update_wlan(
        wlan_id: str,
        updates: dict[str, Any],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Patch fields on an existing WiFi SSID.

        Mutates controller state (``dry_run=True`` previews): only the keys in
        ``updates`` change. A new ``security``, ``wpa_mode`` or ``x_passphrase``
        can disconnect clients until they re-authenticate; the passphrase is
        redacted in the response.

        Verified write: the record is re-read and the response carries a
        ``verification`` block (``persisted_fields``, ``unchanged_fields``,
        ``dropped_fields``, ``coerced_fields``, ``unverifiable_fields``).
        ``verified: false`` with ``mutation_applied: true`` means the controller
        accepted but did not store the change exactly: not a rollback, and the
        record may be half changed. ``x_passphrase`` is always unverifiable.

        Example: update_wlan(wlan_id="65f...", updates={"enabled": False})

        Args:
            wlan_id: The ``_id`` from ``list_wlans``.
            updates: Partial WLAN record: ``name``, ``enabled``, ``x_passphrase``,
                ``wpa_mode``, ``hide_ssid``, ``wlan_band``, ``is_guest``.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        refusal = marker_refusal(updates)
        if refusal:
            return err(refusal)
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_update": {"wlan_id": wlan_id, "patch": redact(updates)},
                    "summary": f"Would update WLAN {wlan_id} ({len(updates)} field(s))",
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            outcome = await verified_update(
                lister=backend.list_wlans,
                updater=lambda: backend.update_wlan(wlan_id, updates),
                record_id=wlan_id,
                updates=updates,
            )
            if outcome is None:
                return err(f"wlan {wlan_id} not found")
            record, verification = outcome
            return format_json(
                {
                    "wlan_id": wlan_id,
                    "verification": verification,
                    "wlan": redact(record),
                }
            )
        except UniFiError as exc:
            logger.exception("update_wlan failed", extra={"wlan_id": wlan_id})
            return err(str(exc))

    @mcp.tool(annotations=DESTRUCTIVE)
    @audited("delete_wlan", mutates=True, risk="critical")
    async def delete_wlan(
        wlan_id: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Delete a WiFi SSID, after the person approves or a token is confirmed.

        Approval: by default (``MCP_UNIFI_APPROVAL=token``) it deletes nothing
        and returns a preview ``token`` for ``confirm_destructive_action``
        (expires in 5 minutes). With ``MCP_UNIFI_APPROVAL=elicit`` the server
        asks the person and deletes in this call only once they approve.
        ``dry_run=True`` returns ``would_delete`` with no token.

        When run: APs stop broadcasting it within seconds and its clients
        disconnect at once.

        Example: delete_wlan(wlan_id="65f...")

        Args:
            wlan_id: The ``_id`` from ``list_wlans``.
            controller: Name of the UniFi controller to target.
            dry_run: True returns ``would_delete`` only, with no token.
        """
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_delete": {"wlan_id": wlan_id},
                    "summary": f"Would delete WLAN {wlan_id}",
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            wlans = await backend.list_wlans()
        except UniFiError as exc:
            logger.exception("delete_wlan preview lookup failed", extra={"wlan_id": wlan_id})
            return err(str(exc))

        target = next((w for w in wlans if isinstance(w, dict) and w.get("_id") == wlan_id), None)
        if target is None:
            return err(f"wlan {wlan_id} not found")

        resource = {
            "_id": wlan_id,
            "name": target.get("name"),
            "ssid": target.get("ssid") or target.get("name"),
            "enabled": target.get("enabled"),
        }

        async def _execute() -> str:
            try:
                ok = await backend.delete_wlan(wlan_id)
                return format_json({"deleted": ok, "wlan_id": wlan_id})
            except UniFiError as exc:
                logger.exception("delete_wlan failed", extra={"wlan_id": wlan_id})
                return err(str(exc))

        pending = get_pending_actions().put(
            action="delete_wlan",
            controller=controller,
            resource=resource,
            executor=_execute,
        )
        return format_preview_envelope(pending)
