"""Honeypot tools.

Honeypots are NOT a dedicated REST collection on UniFi Network 9.x. They
live as a list-of-objects (``honeypot``) inside the ``ips`` per-key setting
record. Each entry is ``{"network_id": <_id>, "ip_address": <ip>,
"version": "v4"}`` (verified on UCG-Fiber fw 5.1.12.33296). The
``honeypot_enabled`` toggle in the same record is the global on/off.

We expose three operator-shaped tools (``list_honeypots``,
``create_honeypot``, ``delete_honeypot``) and synthesise a stable ``id``
for each entry (``{network_id}:{ip_address}``) since the controller does
not assign one. The ``id`` is deterministic so the same honeypot keeps
the same id across calls.

Writes go through ``POST /set/setting/ips`` with a partial body that
replaces the ``honeypot`` list wholesale and toggles ``honeypot_enabled``
to track whether the list is empty.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import CREATE, DESTRUCTIVE, READ_ONLY
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules.network._common import (
    NetworkRefError,
    find_network,
    format_json,
    make_err,
    same_network,
)
from mcp_unifi.modules.network._pending import format_preview_envelope, get_pending_actions

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry

logger = logging.getLogger("mcp_unifi.network.honeypot")


def _honeypot_id(entry: dict[str, Any]) -> str:
    """Synthesise a stable id for a honeypot entry.

    UniFi does not assign an ``_id`` to honeypot list entries because they
    live inside a parent setting record. We compose one from the two
    fields a caller actually controls. Stable across repeated calls.
    """
    return f"{entry.get('network_id', '')}:{entry.get('ip_address', '')}"


async def _network_lookup(backend: Any) -> list[dict[str, Any]]:
    """Every network record, for resolving an entry's ``network_id``."""
    return [n for n in await backend.list_networks() if isinstance(n, dict)]


def _enrich(entry: dict[str, Any], networks: list[dict[str, Any]]) -> dict[str, Any]:
    """Attach human-readable network_name to a honeypot entry.

    The entry's ``network_id`` is resolved by ``_id`` or ``legacy_id``: which
    form a Network 11 controller stores in the ``ips`` setting has not been
    seen live, and a lease from before the migration stores the legacy id.
    A reference naming no network, or more than one, gets no name.
    """
    nid = str(entry.get("network_id", ""))
    try:
        net = find_network(networks, nid) or {}
    except NetworkRefError:
        net = {}
    return {
        "id": _honeypot_id(entry),
        "network_id": nid,
        "network_name": net.get("name"),
        "ip": entry.get("ip_address"),
        "version": entry.get("version", "v4"),
    }


def _validate_ipv4(ip: str) -> str | None:
    """Return an error message if ``ip`` is not a valid bare IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except (ipaddress.AddressValueError, ValueError):
        return f"ip {ip!r} is not a valid IPv4 address"
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
        return f"ip {ip} is not a valid LAN honeypot address"
    return None


def _validate_in_subnet(ip: str, network: dict[str, Any]) -> str | None:
    """Return an error message if ``ip`` cannot be a host on ``network``.

    UniFi stores ``ip_subnet`` in gateway form (``192.168.1.1/24``), so the
    interface address is the gateway itself. A honeypot outside the subnet,
    or on the gateway, network or broadcast address, is not a trap any
    client can reach. A network record with no parseable ``ip_subnet`` is
    left to the controller: there is nothing here to check against.
    """
    try:
        iface = ipaddress.IPv4Interface(str(network.get("ip_subnet") or ""))
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
        return None
    addr = ipaddress.IPv4Address(ip)
    net = iface.network
    name = network.get("name") or network.get("_id")
    if addr not in net:
        return f"ip {ip} is outside network {name} ({net})"
    if addr == iface.ip:
        return f"ip {ip} is the gateway address of network {name}"
    if net.prefixlen <= 30 and addr in (net.network_address, net.broadcast_address):
        return f"ip {ip} is the network or broadcast address of {net}"
    return None


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_honeypots", mutates=False, risk="low")
    async def list_honeypots(controller: str = "default") -> str:
        """List configured honeypots and the global honeypot toggle.

        Side effects: None (read-only).

        Returns ``{"enabled": bool, "honeypots": [...]}`` where each entry
        carries ``id`` (synthesised ``network_id:ip``), ``network_id``,
        ``network_name`` (looked up from ``list_networks``), ``ip``, and
        ``version`` (always ``v4`` on UniFi 9.x).

        Example: list_honeypots(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            record = await backend.get_setting("ips")
            networks = await _network_lookup(backend)
        except UniFiError as exc:
            logger.exception("list_honeypots failed")
            return err(str(exc))
        raw = record.get("honeypot", []) or []
        entries = [_enrich(e, networks) for e in raw if isinstance(e, dict)]
        return format_json(
            {
                "enabled": bool(record.get("honeypot_enabled", False)),
                "honeypots": entries,
            }
        )

    @mcp.tool(annotations=CREATE)
    @audited("create_honeypot", mutates=True, risk="high")
    async def create_honeypot(
        network_id: str,
        ip: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Add a honeypot trap to a network.

        Side effects:
        - Reads the current ``ips`` setting, appends a new entry
          ``{"network_id": ..., "ip_address": ..., "version": "v4"}``,
          and writes the updated list back via ``POST /set/setting/ips``.
        - Sets ``honeypot_enabled=true`` on the controller (the toggle
          tracks list non-emptiness).
        - Mutates controller state. Use dry_run=True to preview.

        Refuses to write if the (network_id, ip) pair is already a
        honeypot, if ``ip`` is not a valid LAN IPv4 address, or if ``ip`` is
        outside the network's subnet or is its gateway, network or
        broadcast address.

        Example: create_honeypot(network_id="65f...", ip="10.0.50.2")

        Args:
            network_id: The ``_id`` (or ``legacy_id``) from
                ``list_networks`` for the VLAN the honeypot should live on.
                Written into the entry as given.
            ip: Unallocated IPv4 address inside the target network.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        validation_err = _validate_ipv4(ip)
        if validation_err is not None:
            return err(validation_err)

        try:
            backend = resolve_backend(registry, controller)
            networks = await _network_lookup(backend)
        except UniFiError as exc:
            logger.exception("create_honeypot lookup failed")
            return err(str(exc))

        try:
            network = find_network(networks, network_id)
        except NetworkRefError as exc:
            return err(str(exc))
        if network is None:
            return err(f"network {network_id} not found")
        subnet_err = _validate_in_subnet(ip, network)
        if subnet_err is not None:
            return err(subnet_err)

        try:
            record = await backend.get_setting("ips")
        except UniFiError as exc:
            logger.exception("create_honeypot ips lookup failed")
            return err(str(exc))

        existing = list(record.get("honeypot", []) or [])
        for entry in existing:
            if not isinstance(entry, dict):
                continue
            # The same network named by its other id is the same honeypot.
            if entry.get("ip_address") == ip and same_network(
                networks, entry.get("network_id"), network_id
            ):
                return err(f"honeypot already exists at {ip} on {network_id}")

        new_entry = {"network_id": network_id, "ip_address": ip, "version": "v4"}
        updated = [*existing, new_entry]
        patch: dict[str, Any] = {"honeypot": updated, "honeypot_enabled": True}

        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_patch": {"setting_key": "ips", "patch": patch},
                    "summary": (f"Would add honeypot {ip} on {network.get('name', network_id)}"),
                }
            )

        try:
            await backend.set_setting("ips", patch)
        except UniFiError as exc:
            logger.exception("create_honeypot failed")
            return err(str(exc))
        return format_json(_enrich(new_entry, networks))

    @mcp.tool(annotations=DESTRUCTIVE)
    @audited("delete_honeypot", mutates=True, risk="high")
    async def delete_honeypot(
        id: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Delete a honeypot entry, after the person approves or a token is confirmed.

        With ``MCP_UNIFI_APPROVAL=elicit`` (opt-in) the server shows the person
        the resolved target, asks them through the MCP client, and deletes in
        this same call once they approve; any other answer returns an error and
        deletes nothing. By default (``MCP_UNIFI_APPROVAL=token``) it deletes nothing
        and returns a preview envelope with a ``token``; call
        ``confirm_destructive_action(token)`` to commit (tokens expire after 5
        minutes).

        Side effects:
        - Nothing changes until ``confirm_destructive_action`` runs the
          token (the default), or until the person approves (elicit mode).
        - When run: re-reads the ``ips`` setting, rewrites its
          ``honeypot`` list with only this entry removed (honeypots added
          since the preview are kept), and sets ``honeypot_enabled`` based
          on whether the resulting list is empty.
        - ``dry_run=True`` returns the legacy ``would_delete`` envelope
          with no token (informational only).

        Example: delete_honeypot(id="65f...:10.0.50.2")

        Args:
            id: The synthesised honeypot id from ``list_honeypots`` in
                ``{network_id}:{ip}`` form.
            controller: Name of the UniFi controller to target.
            dry_run: ``True`` skips token generation and returns the legacy
                ``{"dry_run": true, ...}`` envelope. ``False`` (default)
                returns a preview token to confirm (the default), or
                deletes once the person approves in elicit mode.
        """
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_delete": {"honeypot_id": id},
                    "summary": f"Would delete honeypot {id}",
                }
            )

        try:
            backend = resolve_backend(registry, controller)
            record = await backend.get_setting("ips")
        except UniFiError as exc:
            logger.exception("delete_honeypot lookup failed")
            return err(str(exc))

        existing = list(record.get("honeypot", []) or [])
        target_entry = next(
            (e for e in existing if isinstance(e, dict) and _honeypot_id(e) == id), None
        )

        if target_entry is None:
            return err(f"honeypot {id} not found")

        resource = {
            "_id": id,
            "network_id": target_entry.get("network_id"),
            "ip": target_entry.get("ip_address"),
        }

        async def _execute() -> str:
            try:
                # Re-read at confirm time. The list is written back wholesale,
                # so a snapshot taken at preview time would drop any honeypot
                # added while the token was outstanding (and could switch the
                # feature off). Only the previewed entry is removed.
                current = await backend.get_setting("ips")
                entries = list(current.get("honeypot", []) or [])
                remaining = [
                    e for e in entries if not (isinstance(e, dict) and _honeypot_id(e) == id)
                ]
                if len(remaining) == len(entries):
                    return err(f"honeypot {id} not found")
                patch: dict[str, Any] = {
                    "honeypot": remaining,
                    "honeypot_enabled": bool(remaining),
                }
                await backend.set_setting("ips", patch)
                return format_json({"deleted": True, "honeypot_id": id})
            except UniFiError as exc:
                logger.exception("delete_honeypot failed", extra={"honeypot_id": id})
                return err(str(exc))

        pending = get_pending_actions().put(
            action="delete_honeypot",
            controller=controller,
            resource=resource,
            executor=_execute,
        )
        return format_preview_envelope(pending)


__all__ = ["register"]
