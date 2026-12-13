"""Firewall tools: rules (list/create/update/delete) and reusable groups."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import CREATE, DESTRUCTIVE, READ_ONLY, WRITE_IDEMPOTENT
from mcp_unifi.clients.ids import path_segment
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules._params import (
    BoundedName,
    FirewallGroupType,
)
from mcp_unifi.modules.network._common import format_json, make_err
from mcp_unifi.modules.network._pending import format_preview_envelope, get_pending_actions
from mcp_unifi.modules.network._verify import verified_update
from mcp_unifi.modules.network._zone_policy import site_is_zone_based

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry

logger = logging.getLogger("mcp_unifi.network.firewall")

#: Accepted ``group_type`` values for a reusable firewall group.
_FIREWALL_GROUP_TYPES: frozenset[str] = frozenset(
    {"address-group", "ipv6-address-group", "port-group"}
)


def _zbf_refusal(tool: str, policy_tool: str) -> str:
    return (
        f"{tool} refused: this site uses the Zone-Based Firewall (forced on every site "
        "since UniFi Network 11.0.97), which has no legacy firewall rules, so a legacy "
        f"rule write cannot take effect. Use {policy_tool} instead. Nothing was changed."
    )


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    async def _refuse_if_zone_based(
        tool: str, policy_tool: str, controller: str, *, dry_run: bool = False
    ) -> str | None:
        """Error envelope when the site is zone-based, else ``None``.

        Only a state of ``configured`` refuses; ``legacy``, ``unsupported`` and
        ``disabled`` (``UNIFI_WRITE_API=private``) go on exactly as before. When
        the state cannot be read, a real write refuses with the read error
        (the same stance as the provisioning composites: a write that cannot
        prove the site is legacy does not run), while a dry run, which writes
        nothing, previews as it always did.
        """
        try:
            zone_based = await site_is_zone_based(resolve_backend(registry, controller))
        except UniFiError as exc:
            if dry_run:
                logger.warning("dry run could not read the firewall model", exc_info=True)
                return None
            logger.exception("%s: firewall model detection failed", tool)
            return err(str(exc))
        return err(_zbf_refusal(tool, policy_tool)) if zone_based else None

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_firewall_rules", mutates=False, risk="low")
    async def list_firewall_rules(controller: str = "default") -> str:
        """List every legacy-ruleset firewall rule on the controller.

        Side effects: None (read-only).

        Legacy rulesets (``WAN_IN``, ``LAN_IN`` ...) only. On a Zone-Based
        Firewall site (Network 11.0.97 and later) this returns ``[]`` although the
        firewall is configured: use ``list_firewall_policies``, or
        ``audit_open_ports`` for both.

        Returns per rule ``_id``, ``name``, ``ruleset``, ``rule_index``,
        ``action``, ``enabled``, ``protocol`` and ``src_*``/``dst_*`` fields.

        Example: list_firewall_rules(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_firewall_rules())
        except UniFiError as exc:
            logger.exception("list_firewall_rules failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_firewall_policies", mutates=False, risk="low")
    async def list_firewall_policies(controller: str = "default") -> str:
        """List every Zone-Based Firewall policy on the controller (v2 API).

        Side effects: None (read-only).

        Network 11.0.97 and later keep the firewall here; an older console still on
        legacy rulesets returns ``[]`` (see ``list_firewall_rules``).

        Returns per policy ``_id``, ``name``, ``action`` (``ALLOW``, ``BLOCK``,
        ``REJECT``), ``enabled``, ``predefined`` (controller-managed), ``index``,
        ``protocol``, ``ip_version``, and ``source``/``destination`` whose
        ``zone_id`` is a ``list_firewall_zones`` record. Write policies with
        ``create_firewall_policy``, ``update_firewall_policy`` and
        ``delete_firewall_policy``.

        Example: list_firewall_policies(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_firewall_policies())
        except UniFiError as exc:
            logger.exception("list_firewall_policies failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_firewall_zones", mutates=False, risk="low")
    async def list_firewall_zones(controller: str = "default") -> str:
        """List the Zone-Based Firewall zones on the controller (v2 API).

        Side effects: None (read-only).

        Resolves a policy's ``zone_id`` to a zone. Returns per zone ``_id``,
        ``name``, ``zone_key`` (``"wan"``, ``"lan"`` ...), ``default_zone``,
        ``attr_no_edit`` and ``network_ids``. ``[]`` on legacy rulesets.

        Example: list_firewall_zones(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_firewall_zones())
        except UniFiError as exc:
            logger.exception("list_firewall_zones failed")
            return err(str(exc))

    @mcp.tool(annotations=CREATE)
    @audited("create_firewall_rule", mutates=True, risk="high")
    async def create_firewall_rule(
        name: BoundedName,
        ruleset: str,
        action: str,
        rule_index: int = 20000,
        protocol: str = "all",
        src_address: str = "",
        dst_address: str = "",
        src_networkconf_id: str = "",
        dst_networkconf_id: str = "",
        src_networkconf_type: str = "NETv4",
        dst_networkconf_type: str = "NETv4",
        src_port: str = "",
        dst_port: str = "",
        src_firewallgroup_ids: list[str] | None = None,
        dst_firewallgroup_ids: list[str] | None = None,
        logging: bool = False,
        enabled: bool = True,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Create a legacy-ruleset firewall rule on the controller.

        On Zone-Based Firewall sites (every site on UniFi Network 11) this tool
        refuses; use create_firewall_policy.

        Mutates controller state (``dry_run=True`` previews): adds a rule to
        ``ruleset`` at ``rule_index`` (lower runs first), effective on the next
        packet.

        Example: create_firewall_rule(name="Allow IoT to Plex", ruleset="LAN_IN", action="accept", protocol="tcp", src_networkconf_id="65f...", dst_networkconf_id="65a...", dst_port="32400")

        Args:
            name: Display name for the rule.
            ruleset: ``"LAN_IN"``, ``"LAN_OUT"``, ``"LAN_LOCAL"``, ``"WAN_IN"``,
                ``"WAN_OUT"``, ``"WAN_LOCAL"``, ``"GUEST_IN"``, ``"GUEST_OUT"`` or
                ``"GUEST_LOCAL"``.
            action: ``"accept"``, ``"drop"``, or ``"reject"``.
            rule_index: Evaluation order, lower first. User rules start at
                ``20000`` on current controllers (older ones used 2000-3999); a
                lower value fails with ``api.err.FirewallRuleIndexOutOfRange``.
            protocol: ``"all"``, ``"tcp"``, ``"udp"``, ``"icmp"``, etc. Port
                matches need ``"tcp"`` or ``"udp"``.
            src_address: Source CIDR. Empty = any.
            dst_address: Destination CIDR. Empty = any.
            src_networkconf_id: Source network ``_id``, instead of
                ``src_address``.
            dst_networkconf_id: Destination network ``_id``, instead of
                ``dst_address``.
            src_networkconf_type: Type sent with ``src_networkconf_id``.
                Defaults to ``"NETv4"``.
            dst_networkconf_type: Type sent with ``dst_networkconf_id``.
                Defaults to ``"NETv4"``.
            src_port: ``"443"``, ``"80,443"`` or ``"3000-3100"``. Empty = any.
            dst_port: Destination port match, as ``src_port``.
            src_firewallgroup_ids: Firewall group ``_id`` values to match as the
                source.
            dst_firewallgroup_ids: Firewall group ``_id`` values to match as the
                destination.
            logging: ``True`` logs every match.
            enabled: ``False`` creates the rule disabled.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        refusal = await _refuse_if_zone_based(
            "create_firewall_rule", "create_firewall_policy", controller, dry_run=dry_run
        )
        if refusal is not None:
            return refusal
        payload: dict[str, Any] = {
            "name": name,
            "ruleset": ruleset,
            "rule_index": rule_index,
            "action": action,
            "protocol": protocol,
            "enabled": enabled,
        }
        if src_address:
            payload["src_address"] = src_address
        if dst_address:
            payload["dst_address"] = dst_address
        if src_networkconf_id:
            payload["src_networkconf_id"] = src_networkconf_id
            payload["src_networkconf_type"] = src_networkconf_type
        if dst_networkconf_id:
            payload["dst_networkconf_id"] = dst_networkconf_id
            payload["dst_networkconf_type"] = dst_networkconf_type
        if src_port:
            payload["src_port"] = src_port
        if dst_port:
            payload["dst_port"] = dst_port
        for label, group_ids in (
            ("src_firewallgroup_ids", src_firewallgroup_ids),
            ("dst_firewallgroup_ids", dst_firewallgroup_ids),
        ):
            if group_ids:
                try:
                    payload[label] = [path_segment(group_id, label) for group_id in group_ids]
                except UniFiError as exc:
                    return err(str(exc))
        if logging:
            payload["logging"] = True
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_create": {"firewall_rule": payload},
                    "summary": (f"Would create firewall rule '{name}' ({action} on {ruleset})"),
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.create_firewall_rule(payload))
        except UniFiError as exc:
            logger.exception("create_firewall_rule failed", extra={"rule_name": name})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_firewall_rule", mutates=True, risk="high")
    async def update_firewall_rule(
        rule_id: str,
        updates: dict[str, Any],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Patch fields on an existing firewall rule.

        On Zone-Based Firewall sites (every site on UniFi Network 11) this tool
        refuses; use update_firewall_policy.

        Mutates controller state (``dry_run=True`` previews): only the keys in
        ``updates`` change, effective on the next packet.

        Verified write: the rule is re-read and returned with a ``verification``
        block (``verified``, ``mutation_applied``, ``persisted_fields``,
        ``unchanged_fields``, ``dropped_fields``, ``coerced_fields``,
        ``unverifiable_fields``).

        Example: update_firewall_rule(rule_id="65f...", updates={"enabled": False})

        Args:
            rule_id: The ``_id`` from ``list_firewall_rules``.
            updates: Partial rule record: ``enabled``, ``action``, ``protocol``,
                ``rule_index``, ``src_address``, ``dst_address``,
                ``src_networkconf_id``, ``dst_networkconf_id``, ``src_port``,
                ``dst_port``, ``name``.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        refusal = await _refuse_if_zone_based(
            "update_firewall_rule", "update_firewall_policy", controller, dry_run=dry_run
        )
        if refusal is not None:
            return refusal
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_update": {"rule_id": rule_id, "patch": updates},
                    "summary": (f"Would update firewall rule {rule_id} ({len(updates)} field(s))"),
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            outcome = await verified_update(
                lister=backend.list_firewall_rules,
                updater=lambda: backend.update_firewall_rule(rule_id, updates),
                record_id=rule_id,
                updates=updates,
            )
            if outcome is None:
                return err(f"firewall rule {rule_id} not found")
            record, verification = outcome
            return format_json({**(record or {}), "rule_id": rule_id, "verification": verification})
        except UniFiError as exc:
            logger.exception("update_firewall_rule failed", extra={"rule_id": rule_id})
            return err(str(exc))

    @mcp.tool(annotations=DESTRUCTIVE)
    @audited("delete_firewall_rule", mutates=True, risk="critical")
    async def delete_firewall_rule(
        rule_id: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Delete a firewall rule, after the person approves or a token is confirmed.

        On Zone-Based Firewall sites (every site on UniFi Network 11) this tool
        refuses; use delete_firewall_policy.

        Approval: by default (``MCP_UNIFI_APPROVAL=token``) it deletes nothing
        and returns a preview ``token`` for ``confirm_destructive_action``
        (expires in 5 minutes). With ``MCP_UNIFI_APPROVAL=elicit`` the server
        asks the person and deletes in this call only once they approve.
        ``dry_run=True`` returns ``would_delete`` with no token.

        When run: traffic the rule matched falls through to the next rule.

        Example: delete_firewall_rule(rule_id="65f...")

        Args:
            rule_id: The ``_id`` from ``list_firewall_rules``.
            controller: Name of the UniFi controller to target.
            dry_run: True returns ``would_delete`` only, with no token.
        """
        refusal = await _refuse_if_zone_based(
            "delete_firewall_rule", "delete_firewall_policy", controller, dry_run=dry_run
        )
        if refusal is not None:
            return refusal
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_delete": {"rule_id": rule_id},
                    "summary": f"Would delete firewall rule {rule_id}",
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            rules = await backend.list_firewall_rules()
        except UniFiError as exc:
            logger.exception(
                "delete_firewall_rule preview lookup failed", extra={"rule_id": rule_id}
            )
            return err(str(exc))

        target = next((r for r in rules if isinstance(r, dict) and r.get("_id") == rule_id), None)
        if target is None:
            return err(f"firewall rule {rule_id} not found")

        resource = {
            "_id": rule_id,
            "name": target.get("name"),
            "ruleset": target.get("ruleset"),
            "action": target.get("action"),
            "enabled": target.get("enabled"),
        }

        async def _execute() -> str:
            # The token may be minutes old and a site can migrate to zones in
            # that time, so the guard runs again at commit.
            refusal = await _refuse_if_zone_based(
                "delete_firewall_rule", "delete_firewall_policy", controller
            )
            if refusal is not None:
                return refusal
            try:
                ok = await backend.delete_firewall_rule(rule_id)
                return format_json({"deleted": ok, "rule_id": rule_id})
            except UniFiError as exc:
                logger.exception("delete_firewall_rule failed", extra={"rule_id": rule_id})
                return err(str(exc))

        pending = get_pending_actions().put(
            action="delete_firewall_rule",
            controller=controller,
            resource=resource,
            executor=_execute,
        )
        return format_preview_envelope(pending)

    # ------------------------------------------------------------------
    # Firewall groups (reusable address/port objects)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_firewall_groups", mutates=False, risk="low")
    async def list_firewall_groups(controller: str = "default") -> str:
        """List reusable firewall groups (address, IPv6-address, and port groups).

        Side effects: None (read-only).

        Returns per group ``_id``, ``name``, ``group_type`` (``address-group``,
        ``ipv6-address-group``, ``port-group``) and ``group_members``.

        Example: list_firewall_groups(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_firewall_groups())
        except UniFiError as exc:
            logger.exception("list_firewall_groups failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_firewall_group_details", mutates=False, risk="low")
    async def get_firewall_group_details(group_id: str, controller: str = "default") -> str:
        """Show one firewall group's full record by ``_id``.

        Side effects: None (read-only). Read it before ``update_firewall_group``.

        Example: get_firewall_group_details(group_id="65f...")

        Args:
            group_id: The ``_id`` from ``list_firewall_groups``.
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            groups = await backend.list_firewall_groups()
        except UniFiError as exc:
            logger.exception("get_firewall_group_details failed", extra={"group_id": group_id})
            return err(str(exc))
        target = next((g for g in groups if isinstance(g, dict) and g.get("_id") == group_id), None)
        if target is None:
            return err(f"firewall group {group_id} not found")
        return format_json(target)

    @mcp.tool(annotations=CREATE)
    @audited("create_firewall_group", mutates=True, risk="medium")
    async def create_firewall_group(
        name: BoundedName,
        group_type: FirewallGroupType,
        members: list[str],
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Create a reusable firewall group of addresses, IPv6 addresses, or ports.

        Mutates controller state (``dry_run=True`` previews): adds the group,
        which does nothing until a rule or policy references it.

        Example: create_firewall_group(name="IoT Subnets", group_type="address-group", members=["10.50.0.0/24", "10.60.0.0/24"])

        Args:
            name: Display name for the group.
            group_type: ``"address-group"`` (IPv4), ``"ipv6-address-group"`` or
                ``"port-group"``.
            members: CIDRs or IPs, or for a port group ports and ranges
                (``"443"``, ``"8000-8100"``).
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        gt = group_type.strip().lower()
        if gt not in _FIREWALL_GROUP_TYPES:
            return err(
                f"invalid group_type {group_type!r}: use address-group, "
                "ipv6-address-group, or port-group"
            )
        payload: dict[str, Any] = {
            "name": name,
            "group_type": gt,
            "group_members": list(members),
        }
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_create": {"firewall_group": payload},
                    "summary": (f"Would create {gt} '{name}' with {len(members)} member(s)"),
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.create_firewall_group(payload))
        except UniFiError as exc:
            logger.exception("create_firewall_group failed", extra={"group_name": name})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("update_firewall_group", mutates=True, risk="high")
    async def update_firewall_group(
        group_id: str,
        name: BoundedName = "",
        members: list[str] | None = None,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Rename a firewall group or replace its members (read-modify-write).

        Mutates controller state (``dry_run=True`` previews the before/after):
        - ``members`` REPLACES the list: pass the full set. Read it first with
          ``get_firewall_group_details``. ``group_type`` cannot change.
        - Every rule using the group sees the new members at once.

        Example: update_firewall_group(group_id="65f...", members=["10.50.0.0/24", "10.70.0.0/24"])

        Args:
            group_id: The ``_id`` from ``list_firewall_groups``.
            name: New display name. Empty (default) keeps it.
            members: New full member list. ``None`` (default) keeps it.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the before/after diff without applying it.
        """
        if not name and members is None:
            return err("update_firewall_group requires at least one of name, members")
        try:
            backend = resolve_backend(registry, controller)
            groups = await backend.list_firewall_groups()
        except UniFiError as exc:
            logger.exception("update_firewall_group lookup failed", extra={"group_id": group_id})
            return err(str(exc))
        existing = next(
            (g for g in groups if isinstance(g, dict) and g.get("_id") == group_id), None
        )
        if existing is None:
            return err(f"firewall group {group_id} not found")

        # Full-PUT read-modify-write: send the whole record back with the
        # requested fields changed so the controller doesn't drop untouched
        # keys (group_type, site_id, etc.).
        payload: dict[str, Any] = {k: v for k, v in existing.items() if k != "_id"}
        before = {
            "name": existing.get("name"),
            "group_type": existing.get("group_type"),
            "group_members": existing.get("group_members"),
        }
        if name:
            payload["name"] = name
        if members is not None:
            payload["group_members"] = list(members)
        after = {
            "name": payload.get("name"),
            "group_type": payload.get("group_type"),
            "group_members": payload.get("group_members"),
        }
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_update": {
                        "group_id": group_id,
                        "before": before,
                        "after": after,
                    },
                    "summary": f"Would update firewall group {existing.get('name')!r}",
                }
            )
        try:
            updated = await backend.update_firewall_group(group_id, payload)
            if updated is None:
                return err(f"firewall group {group_id} not found")
            return format_json(updated)
        except UniFiError as exc:
            logger.exception("update_firewall_group failed", extra={"group_id": group_id})
            return err(str(exc))

    @mcp.tool(annotations=DESTRUCTIVE)
    @audited("delete_firewall_group", mutates=True, risk="high")
    async def delete_firewall_group(
        group_id: str,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Delete a firewall group, after the person approves or a token is confirmed.

        Approval: by default (``MCP_UNIFI_APPROVAL=token``) it deletes nothing
        and returns a preview ``token`` for ``confirm_destructive_action``
        (expires in 5 minutes). With ``MCP_UNIFI_APPROVAL=elicit`` the server
        asks the person and deletes in this call only once they approve.
        ``dry_run=True`` returns ``would_delete`` with no token.

        When run: the controller refuses while any rule still references the
        group; detach it first.

        Example: delete_firewall_group(group_id="65f...")

        Args:
            group_id: The ``_id`` from ``list_firewall_groups``.
            controller: Name of the UniFi controller to target.
            dry_run: True returns ``would_delete`` only, with no token.
        """
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "would_delete": {"group_id": group_id},
                    "summary": f"Would delete firewall group {group_id}",
                }
            )
        try:
            backend = resolve_backend(registry, controller)
            groups = await backend.list_firewall_groups()
        except UniFiError as exc:
            logger.exception(
                "delete_firewall_group preview lookup failed", extra={"group_id": group_id}
            )
            return err(str(exc))

        target = next((g for g in groups if isinstance(g, dict) and g.get("_id") == group_id), None)
        if target is None:
            return err(f"firewall group {group_id} not found")

        resource = {
            "_id": group_id,
            "name": target.get("name"),
            "group_type": target.get("group_type"),
        }

        async def _execute() -> str:
            try:
                ok = await backend.delete_firewall_group(group_id)
                return format_json({"deleted": ok, "group_id": group_id})
            except UniFiError as exc:
                logger.exception("delete_firewall_group failed", extra={"group_id": group_id})
                return err(str(exc))

        pending = get_pending_actions().put(
            action="delete_firewall_group",
            controller=controller,
            resource=resource,
            executor=_execute,
        )
        return format_preview_envelope(pending)
