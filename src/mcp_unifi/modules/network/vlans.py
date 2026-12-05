"""Network/VLAN tools: list, create, update, delete."""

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
    VlanId,
)
from mcp_unifi.modules.network._common import (
    format_json,
    make_err,
    normalize_ip_subnet,
    subnet_to_dhcp,
)
from mcp_unifi.modules.network._pending import format_preview_envelope, get_pending_actions
from mcp_unifi.modules.network._verify import verified_update
from mcp_unifi.redaction import redact
from mcp_unifi.untrusted import lookalike_key

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry

logger = logging.getLogger("mcp_unifi.network.vlans")


def _dhcp_range_left_outside(current: dict[str, Any], updates: dict[str, Any]) -> str | None:
    """Explain why a subnet change must carry its DHCP pool, or ``None``.

    ``update_vlan(updates={"ip_subnet": ...})`` on its own leaves
    ``dhcpd_start`` / ``dhcpd_stop`` in the old range on the controller, and
    the verified write reported ``verified: true`` because every field the
    caller asked for did persist (issue #124, item 6). A pool outside its
    subnet is a network no client can get an address on. The check runs only
    when ``ip_subnet`` changes and only complains about a pool bound the
    caller did not also supply; bounds the caller passes are the controller's
    to validate.
    """
    if "ip_subnet" not in updates:
        return None
    try:
        network = ipaddress.ip_network(str(updates["ip_subnet"]), strict=False)
    except ValueError:
        return None
    stale: list[str] = []
    for key in ("dhcpd_start", "dhcpd_stop"):
        if key in updates:
            continue
        value = current.get(key)
        if not value:
            continue
        try:
            address = ipaddress.ip_address(str(value))
        except ValueError:
            continue
        if address not in network:
            stale.append(f"{key}={value}")
    if not stale:
        return None
    return (
        f"ip_subnet {updates['ip_subnet']} would leave {' and '.join(stale)} outside the new "
        "subnet. Pass dhcpd_start and dhcpd_stop in the same update; the controller keeps "
        "the old pool otherwise and no client on the network can get an address."
    )


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_networks", mutates=False, risk="low")
    async def list_networks(controller: str = "default") -> str:
        """List every network/VLAN configured on the controller.

        Side effects: None (read-only).

        Returns one record per network with ``_id``, ``name``, ``purpose``,
        ``vlan``, ``vlan_enabled``, ``ip_subnet``, ``dhcpd_enabled``,
        ``dhcpd_start``, ``dhcpd_stop``, and ``enabled``. Records also carry
        their IPv6 state inline: ``ipv6_interface_type`` (``none``/``pd``/
        ``static``), ``ipv6_ra_enabled`` (router advertisements), and
        ``ipv6_client_address_assignment`` (``slaac``/``dhcpv6``). Use
        ``set_lan_ipv6`` to change those, or ``get_wan_ipv6`` /
        ``set_wan_ipv6`` for the WAN uplink's IPv6 config.

        Example: list_networks(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            # Network records carry VPN key material: WireGuard
            # ``x_private_key`` / ``x_preshared_key``, site-to-site
            # ``x_ipsec_pre_shared_key``, RADIUS ``x_secret``. See
            # mcp_unifi.redaction for why this is not optional.
            return format_json(redact(await backend.list_networks()))
        except UniFiError as exc:
            logger.exception("list_networks failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_network_details", mutates=False, risk="low")
    async def get_network_details(
        network_id: str = "",
        name: BoundedName = "",
        controller: str = "default",
    ) -> str:
        """Show one network's full record, grouped into readable sections.

        Side effects: None (read-only). This is the deep view that complements
        ``list_networks`` (the summary). Use it to inspect a network's DHCP
        scope, IPv6 configuration, and VPN fields before editing with
        ``update_vlan`` / ``set_lan_ipv6``.

        Resolve the network by ``network_id`` (preferred, from
        ``list_networks``) or by ``name`` (case-insensitive; errors if the name
        is ambiguous). Returns:

        - ``network``: identity fields (``_id``, ``name``, ``purpose``,
          ``vlan``, ``vlan_enabled``, ``ip_subnet``, ``enabled``,
          ``networkgroup``).
        - ``dhcp``: every ``dhcpd_*`` key (lease window, gateway/DNS toggles,
          lease time, NTP/WINS) plus the IPv6 DHCP (``dhcpdv6_*``) keys.
        - ``ipv6``: the LAN IPv6 view: ``ipv6_interface_type``,
          ``ipv6_ra_enabled``, ``ipv6_client_address_assignment``,
          ``ipv6_pd_start`` / ``ipv6_pd_stop`` (the delegated-prefix window),
          and the RA tuning keys. Empty section on a network with no IPv6.
        - ``vpn``: VPN-related keys (``vpn_type``, ``*_vpn_*``,
          ``remote_vpn_*``) when the network is a VPN; empty otherwise.
        - ``raw``: the complete unfiltered record, so nothing is hidden.

        Example: get_network_details(name="Default")

        Args:
            network_id: The ``_id`` from ``list_networks``. Wins over ``name``
                when both are given.
            name: Network display name (case-insensitive) as an alternative to
                ``network_id``. Errors if more than one network matches.
            controller: Name of the UniFi controller to target.
        """
        if not network_id and not name:
            return err("get_network_details requires network_id or name")
        try:
            backend = resolve_backend(registry, controller)
            networks = await backend.list_networks()
        except UniFiError as exc:
            logger.exception("get_network_details failed")
            return err(str(exc))

        target: dict[str, Any] | None = None
        if network_id:
            target = next(
                (n for n in networks if isinstance(n, dict) and n.get("_id") == network_id),
                None,
            )
            if target is None:
                return err(f"network {network_id} not found")
        else:
            # Both sides neutralised (ADR 0013): the agent reads names
            # cleaned, so a record whose raw name differs only in hidden or
            # control characters must count as a match, and two such records
            # are ambiguous and refused below rather than one picked silently.
            wanted = lookalike_key(name)
            matches = [
                n
                for n in networks
                if isinstance(n, dict) and lookalike_key(str(n.get("name", ""))) == wanted
            ]
            if not matches:
                return err(f"network named {name!r} not found")
            if len(matches) > 1:
                ids = ", ".join(str(m.get("_id")) for m in matches)
                return err(f"multiple networks named {name!r}; pass network_id (ids: {ids})")
            target = matches[0]

        identity_keys = (
            "_id",
            "name",
            "purpose",
            "vlan",
            "vlan_enabled",
            "ip_subnet",
            "enabled",
            "networkgroup",
            "domain_name",
            "is_nat",
        )
        sections = {
            "network": {k: target[k] for k in identity_keys if k in target},
            "dhcp": {
                k: v
                for k, v in target.items()
                if k.startswith("dhcpd_") or k.startswith("dhcpdv6_")
            },
            "ipv6": {k: v for k, v in target.items() if k.startswith("ipv6_")},
            "vpn": {
                k: v
                for k, v in target.items()
                if "vpn" in k.lower() or k.startswith("radiusprofile_")
            },
            "raw": target,
        }
        # ``raw`` and ``vpn`` both expose the whole record, key material
        # included; redact covers every section in one walk.
        return format_json(redact({"controller": controller, **sections}))

    @mcp.tool(annotations=CREATE)
    @audited("create_vlan", mutates=True, risk="high")
    async def create_vlan(
        name: BoundedName,
        vlan_id: VlanId,
        subnet: str,
        dhcp_start: str = "",
        dhcp_stop: str = "",
        purpose: BoundedName = "corporate",
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Create a VLAN-tagged network on the controller.

        Side effects:
        - Adds a new network record with the given VLAN ID, IP subnet, and
          DHCP scope. The first usable address (.1) becomes the gateway.
        - Mutates controller state. Use dry_run=True to preview the change
          without applying.

        Example: create_vlan(name="iot", vlan_id=50, subnet="10.50.0.0/24")

        Args:
            name: Network display name (e.g. ``"iot"``, ``"cameras"``).
            vlan_id: 802.1Q VLAN ID, 2-4094.
            subnet: Subnet in either gateway-IP form (``"10.50.0.1/24"``,
                what the UniFi controller stores) or network form
                (``"10.50.0.0/24"``). Network form is auto-promoted to
                gateway form before the POST so callers don't have to
                remember which one UniFi wants. /24 only.
            dhcp_start: First DHCP lease address. Empty = derived from
                ``IOT_DHCP_START_OFFSET``.
            dhcp_stop: Last DHCP lease address. Empty = derived from
                ``IOT_DHCP_STOP_OFFSET``.
            purpose: ``"corporate"`` for normal LANs, ``"guest"`` for
                hotspot-style isolation.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it. Returns the
                predicted change set.
        """
        if not 2 <= vlan_id <= 4094:
            return err(f"vlan_id {vlan_id} out of range (2-4094)")

        normalized_subnet = normalize_ip_subnet(subnet)

        if not dhcp_start or not dhcp_stop:
            _, default_start, default_stop = subnet_to_dhcp(
                normalized_subnet,
                settings.iot_dhcp_start_offset,
                settings.iot_dhcp_stop_offset,
            )
            dhcp_start = dhcp_start or default_start
            dhcp_stop = dhcp_stop or default_stop

        payload: dict[str, Any] = {
            "name": name,
            "purpose": purpose,
            "vlan_enabled": True,
            "vlan": vlan_id,
            "ip_subnet": normalized_subnet,
            "dhcpd_enabled": True,
            "dhcpd_start": dhcp_start,
            "dhcpd_stop": dhcp_stop,
            "enabled": True,
        }
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_create": {"network": payload},
                    "summary": (f"Would create VLAN '{name}' (id={vlan_id}) on {subnet}"),
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.create_network(payload))
        except UniFiError as exc:
            logger.exception("create_vlan failed", extra={"vlan_name": name})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_vlan", mutates=True, risk="critical")
    async def update_vlan(
        network_id: str,
        updates: dict[str, Any],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Patch fields on an existing VLAN/network record.

        Side effects:
        - Modifies the named network in place. Only fields supplied in
          ``updates`` change; everything else is preserved.
        - Changes to ``vlan`` or ``ip_subnet`` may disconnect clients on the
          affected network. A change to ``ip_subnet`` that would leave the
          existing ``dhcpd_start`` / ``dhcpd_stop`` outside the new subnet is
          refused unless both are passed in the same update, because the
          controller keeps the old pool and the network then hands out no
          addresses.
        - Mutates controller state. Use dry_run=True to preview the change
          without applying.

        Verified write: after applying, the network is re-read from the
        controller and the response carries a ``verification`` block listing
        ``persisted_fields``, ``unchanged_fields`` (already correct before
        the write), ``dropped_fields`` (silently discarded by the
        controller), ``coerced_fields`` (stored with a different value or
        type), and ``unverifiable_fields``. ``purpose`` is a known coercion
        site: controllers running the zone-based firewall model may accept
        ``purpose="guest"`` and store ``"corporate"``. A response with
        ``verified: false`` and ``mutation_applied: true`` means the
        controller accepted the write but did not store it exactly — that is
        **not a rollback**, and the record may be in a mixed state.

        Example: update_vlan(network_id="65f...", updates={"enabled": False})

        Args:
            network_id: The ``_id`` from ``list_networks``.
            updates: Partial network record. Common keys: ``name``, ``vlan``
                (1-4094), ``ip_subnet`` (network form ``10.50.0.0/24`` is
                promoted to gateway form, as in ``create_vlan``),
                ``dhcpd_start``, ``dhcpd_stop``, ``enabled``,
                ``mdns_enabled`` (toggle the per-VLAN mDNS reflector
                independently of network creation), ``purpose``.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it. Returns the
                predicted change set.
        """
        # Same input handling as create_vlan: a network-form subnet
        # (10.0.60.0/24) is promoted to the gateway form UniFi stores
        # (10.0.60.1/24); update_vlan used to write the network form verbatim,
        # which create_vlan never sends. A VLAN id outside 802.1Q's 1-4094 is
        # refused. create_vlan's stricter 2-4094 is not applied here, because
        # an existing network may legitimately sit on VLAN 1.
        vlan = updates.get("vlan")
        if isinstance(vlan, int) and not isinstance(vlan, bool) and not 1 <= vlan <= 4094:
            return err(f"vlan {vlan} out of range (1-4094)")
        if isinstance(updates.get("ip_subnet"), str):
            updates = {**updates, "ip_subnet": normalize_ip_subnet(updates["ip_subnet"])}
        if "ip_subnet" in updates:
            try:
                backend = resolve_backend(registry, controller)
                networks = await backend.list_networks()
            except UniFiError as exc:
                logger.exception("update_vlan pre-read failed", extra={"network_id": network_id})
                return err(str(exc))
            current = next(
                (n for n in networks if isinstance(n, dict) and n.get("_id") == network_id), None
            )
            if current is None:
                return err(f"network {network_id} not found")
            problem = _dhcp_range_left_outside(current, updates)
            if problem:
                return err(problem)
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_update": {"network_id": network_id, "patch": redact(updates)},
                    "summary": f"Would update VLAN {network_id} ({len(updates)} field(s))",
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            outcome = await verified_update(
                lister=backend.list_networks,
                updater=lambda: backend.update_network(network_id, updates),
                record_id=network_id,
                updates=updates,
            )
            if outcome is None:
                return err(f"network {network_id} not found")
            record, verification = outcome
            return format_json(
                {
                    "network_id": network_id,
                    "verification": verification,
                    # Network records carry VPN key material (IPsec PSK,
                    # WireGuard private key, RADIUS secret). The read path
                    # redacts; the write path must too.
                    "network": redact(record),
                }
            )
        except UniFiError as exc:
            logger.exception("update_vlan failed", extra={"network_id": network_id})
            return err(str(exc))

    @mcp.tool(annotations=DESTRUCTIVE)
    # Classified mutating even though this first phase only mints a preview
    # token: it is half of one destructive operation, and preview-then-confirm
    # is an interlock against mistakes, not an access control. Every ``delete_*``
    # tool is classified the same way, as is ``confirm_destructive_action``.
    @audited("delete_vlan", mutates=True, risk="critical")
    async def delete_vlan(
        network_id: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Delete a VLAN/network, after the person approves or a token is confirmed.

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
        - When run: removes the network record. Any WLANs, firewall rules,
          or DHCP reservations still referencing it must be detached first
          or the controller will reject the request. Clients on this VLAN
          lose connectivity.
        - ``dry_run=True`` returns the legacy ``would_delete`` envelope with
          no token — purely informational, no commit step possible.

        Example: delete_vlan(network_id="65f...")

        Args:
            network_id: The ``_id`` from ``list_networks``.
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
                    "would_delete": {"network_id": network_id},
                    "summary": f"Would delete VLAN {network_id}",
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            networks = await backend.list_networks()
        except UniFiError as exc:
            logger.exception("delete_vlan preview lookup failed", extra={"network_id": network_id})
            return err(str(exc))

        target = next(
            (n for n in networks if isinstance(n, dict) and n.get("_id") == network_id), None
        )
        if target is None:
            return err(f"network {network_id} not found")

        resource = {
            "_id": network_id,
            "name": target.get("name"),
            "vlan": target.get("vlan"),
            "ip_subnet": target.get("ip_subnet"),
        }

        async def _execute() -> str:
            try:
                ok = await backend.delete_network(network_id)
                return format_json({"deleted": ok, "network_id": network_id})
            except UniFiError as exc:
                logger.exception("delete_vlan failed", extra={"network_id": network_id})
                return err(str(exc))

        pending = get_pending_actions().put(
            action="delete_vlan",
            controller=controller,
            resource=resource,
            executor=_execute,
        )
        return format_preview_envelope(pending)
