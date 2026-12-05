"""mDNS proxy (Multicast DNS reflector) tools, backed by the ``mdns`` site setting.

WHERE THE SETTING LIVES (probed read-only, UCG-Fiber, Network 11.0.99, 2026-12-05)
-----------------------------------------------------------------------------------
``GET /rest/setting/mdns`` returns one record::

    {"key": "mdns", "mode": "auto", "enabled_for": "none",
     "enabled_for_network_ids": [],
     "predefined_services": [{"code": "apple_airPlay"}, ... 24 codes],
     "custom_services": []}

``mode`` is ``auto``, ``all`` or ``custom``. Only in ``custom`` mode does the
gateway use the two service lists: it forwards exactly the listed predefined
services plus the custom ones. ``all`` forwards every service. A custom
service is ``{"name": ..., "address": "_x._tcp.local"}``. The allowed modes
and the custom-entry shape come from the community Terraform provider
(``ubiquiti-community/terraform-provider-unifi``, ``unifi/setting_mdns.go``),
read 2026-12-05; the live record had no custom entry to show its shape.

The network selection is NOT edited here. On Network 11 it is held in the v2
``global/config/network`` object (``mdns_enabled_for``), and the legacy
``enabled_for`` fields and each network's ``mdns_enabled`` flag mirror it.
On the probed 11.0.99 gateway the sources disagree: v2 and the legacy mirror
say ``"none"`` while every LAN's ``mdns_enabled`` is true, and mDNS from the
Default network does reach TRUSTED. ``get_mdns_settings`` reports all three
and says whether they agree, rather than trusting one.

FAILURE MODES THIS MODULE IS BUILT AGAINST
------------------------------------------
1. **Replace instead of merge.** ``POST /set/setting/mdns`` merges top-level
   keys, so a ``custom_services`` list in the body REPLACES the stored list.
   Sending only the new service would drop every existing one. The list is
   always recomputed as (current - remove) + add.
2. **Stale confirm.** Preview tokens live five minutes. The list is recomputed
   from a fresh read inside the confirm step, never from the preview snapshot,
   so a service added by someone else in between survives.
3. **A mode the tool does not model.** Like ``set_wan_ipv6``, writing around a
   mode it does not understand would empty the setting. Unknown modes are
   refused, ``all`` is refused (it already forwards everything), and leaving
   ``auto`` requires an explicit ``switch_to_custom=True``. The switch keeps
   every predefined code already listed.
4. **"ok" and ignored.** The controller answers some mDNS writes with ``rc:
   ok`` and does not store them. Every write is read back and an error is
   returned if the stored record does not hold the intended state.
"""

from __future__ import annotations

import asyncio
import copy
import logging
import re
import weakref
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import READ_ONLY, WRITE_IDEMPOTENT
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

logger = logging.getLogger("mcp_unifi.network.mdns")

SETTING_KEY = "mdns"

#: Modes the tool understands. Anything else is refused on write.
KNOWN_MODES = frozenset({"auto", "all", "custom"})

_MODE_MEANING = {
    "auto": "forwards the gateway's built-in service set; custom_services are not used",
    "all": "forwards every mDNS service between the covered networks",
    "custom": "forwards only predefined_services plus custom_services",
}

#: ``_name._tcp`` or ``_name._udp``, optionally with ``.local``. RFC 6763
#: service names are at most 15 characters; 63 is the DNS label limit and the
#: looser bound here, so the controller stays the judge of anything stricter.
_SERVICE_RE = re.compile(r"^_[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\._(tcp|udp)(\.local\.?)?$")

MAX_SERVICES_PER_CALL = 20

#: One lock per controller around the confirm step's read, write and read-back.
#: Two confirmations in this process would otherwise read the same list and the
#: second write would drop the first one's edit (Codex review, PR #295).
#: Keyed by the backend object, not the controller name, so "default" and the
#: controller's own name share one lock (Codex review round 2).
#: Weak keys: a lock lives exactly as long as its backend, so a rebuilt server
#: never inherits a lock bound to an old event loop (Codex review round 3).
_WRITE_LOCKS: weakref.WeakKeyDictionary[object, asyncio.Lock] = weakref.WeakKeyDictionary()


def _write_lock(backend: object) -> asyncio.Lock:
    lock = _WRITE_LOCKS.get(backend)
    if lock is None:
        lock = _WRITE_LOCKS[backend] = asyncio.Lock()
    return lock


def service_key(value: str) -> str:
    """Comparison key for a service type: lowercase, no ``.local`` suffix."""
    text = value.strip().lower().rstrip(".")
    return text.removesuffix(".local")


def _canonical(value: str) -> str:
    """The stored form: ``_name._tcp.local`` (the form the provider documents)."""
    return f"{service_key(value)}.local"


def _default_name(value: str) -> str:
    """``_home-assistant._tcp`` -> ``home-assistant``: a readable display name for a new entry."""
    return service_key(value).split(".", 1)[0].lstrip("_")


def _codes(record: UniFiRecord) -> list[str]:
    codes = []
    for item in record.get("predefined_services") or []:
        if isinstance(item, dict) and item.get("code"):
            codes.append(str(item["code"]))
        elif isinstance(item, str) and item:
            codes.append(item)
    return codes


def _customs(record: UniFiRecord) -> list[dict[str, Any]]:
    return [
        {"name": item.get("name"), "address": item.get("address")}
        for item in record.get("custom_services") or []
        if isinstance(item, dict)
    ]


def _custom_keys(record: UniFiRecord) -> list[str]:
    return [service_key(str(c["address"])) for c in _customs(record) if c.get("address")]


def _service_view(record: UniFiRecord) -> dict[str, Any]:
    mode = str(record.get("mode", ""))
    return {
        "mode": mode,
        "mode_meaning": _MODE_MEANING.get(mode, "unknown mode; this tool will not write it"),
        "custom_services_in_effect": mode == "custom",
        "predefined_services": _codes(record),
        "custom_services": _customs(record),
    }


def plan_services(
    current: UniFiRecord,
    add: list[str],
    remove: list[str],
    switch_to_custom: bool,
) -> tuple[dict[str, Any] | None, str | None]:
    """Compute the patch for ``current``. Returns ``(patch, None)`` or ``(None, error)``.

    The new ``custom_services`` list is built from ``current``'s list, so
    every existing entry not named in ``remove`` is carried, unchanged, into
    the body (failure mode 1). ``patch`` is ``{}`` when nothing would change.
    """
    mode = str(current.get("mode", ""))
    if mode not in KNOWN_MODES:
        return None, (
            f"The controller's mDNS mode is {mode!r}, which this tool does not "
            f"model (known: {sorted(KNOWN_MODES)}). Nothing was written."
        )
    if mode == "all":
        return None, (
            "mDNS mode is 'all': every service is already forwarded, and the "
            "custom service list is not used. Nothing was written."
        )
    if mode == "auto" and not switch_to_custom and add:
        return None, (
            "mDNS mode is 'auto', where custom services are not used. To forward "
            "a custom service the mode must change to 'custom', which forwards "
            "only the listed predefined services plus the custom ones. Call again "
            "with switch_to_custom=True to do that; every predefined service "
            "listed now is kept. Nothing was written."
        )

    existing = copy.deepcopy(list(current.get("custom_services") or []))
    existing_keys = [
        service_key(str(item.get("address", ""))) if isinstance(item, dict) else ""
        for item in existing
    ]
    remove_keys = {service_key(r) for r in remove}
    missing = sorted(remove_keys - set(existing_keys))
    if missing:
        return None, (
            f"Not in the custom service list: {missing}. Current custom services: "
            f"{_custom_keys(current) or 'none'}. Nothing was written."
        )

    kept = [
        item for item, key in zip(existing, existing_keys, strict=True) if key not in remove_keys
    ]
    kept_keys = {key for key in existing_keys if key not in remove_keys}
    for raw in add:
        key = service_key(raw)
        if key in kept_keys:
            continue
        kept.append({"name": _default_name(raw), "address": _canonical(raw)})
        kept_keys.add(key)

    patch: dict[str, Any] = {}
    if kept != existing:
        patch["custom_services"] = kept
    if mode == "auto" and switch_to_custom and add:
        if not _codes(current):
            return None, (
                "mDNS mode is 'auto' but the controller lists no predefined "
                "services. Switching to 'custom' would forward only the custom "
                "services and stop every built-in one (AirPlay, Chromecast, "
                "printers). Nothing was written."
            )
        patch["mode"] = "custom"
        # Sent explicitly so the switch forwards exactly what is listed now.
        patch["predefined_services"] = copy.deepcopy(list(current.get("predefined_services") or []))
        patch.setdefault("custom_services", kept)
    return patch, None


def _after(current: UniFiRecord, patch: dict[str, Any]) -> dict[str, Any]:
    return {**copy.deepcopy(dict(current)), **copy.deepcopy(patch)}


def _verify(stored: UniFiRecord, intended: dict[str, Any]) -> list[str]:
    """Return what the stored record lacks compared to the intended state."""
    problems = []
    if stored.get("mode") != intended.get("mode"):
        problems.append(f"mode is {stored.get('mode')!r}, intended {intended.get('mode')!r}")
    # Sets: a controller that de-duplicates or reorders has still stored it.
    if set(_custom_keys(stored)) != set(_custom_keys(intended)):
        problems.append(
            f"custom services are {sorted(set(_custom_keys(stored)))}, "
            f"intended {sorted(set(_custom_keys(intended)))}"
        )
    if set(_codes(stored)) != set(_codes(intended)):
        lost = sorted(set(_codes(intended)) - set(_codes(stored)))
        problems.append(f"predefined services differ; missing {lost}")
    return problems


def _covered_ids(source: dict[str, Any], flags: list[dict[str, Any]]) -> list[str] | None:
    """Network ids a source says mDNS covers, or None when it reports nothing usable."""
    enabled_for = source.get("enabled_for")
    if enabled_for == "all":
        return sorted(str(f["_id"]) for f in flags)
    if enabled_for == "some":
        ids = source.get("enabled_for_network_ids")
        if not isinstance(ids, list):
            return None  # "some" without the list reports nothing comparable
        return sorted(str(i) for i in ids)
    if enabled_for == "none":
        return []
    return None


def _coverage_agreement(
    v2: dict[str, Any] | None, mirror: dict[str, Any], flags: list[dict[str, Any]]
) -> bool | None:
    """Compare every pair of coverage sources that both report something.

    ``None`` only when no pair can be compared. A missing source never makes
    the others agree or disagree (Codex review, PR #295, two rounds).
    """
    reports: list[list[str]] = []
    if v2 is not None and "read_error" not in v2:
        v2_ids = _covered_ids(v2, flags)
        if v2_ids is not None:
            reports.append(v2_ids)
    mirror_ids = _covered_ids(mirror, flags)
    if mirror_ids is not None:
        reports.append(mirror_ids)
    if any(isinstance(f["mdns_enabled"], bool) for f in flags):
        reports.append(sorted(str(f["_id"]) for f in flags if f["mdns_enabled"] is True))
    if len(reports) < 2:
        return None
    return all(r == reports[0] for r in reports[1:])


async def _network_view(backend: Backend, record: UniFiRecord) -> dict[str, Any]:
    """The three places a controller keeps mDNS network coverage, side by side."""
    try:
        global_cfg = await backend.get_global_network_config()
    except UniFiError as exc:
        global_cfg = {"_error": str(exc)}
    networks = await backend.list_networks()
    flags = [
        {"name": n.get("name"), "_id": n.get("_id"), "mdns_enabled": n.get("mdns_enabled")}
        for n in networks
        if n.get("purpose") not in {"wan", "remote-user-vpn", "site-vpn", "vpn-client"}
    ]
    mirror = {
        "enabled_for": record.get("enabled_for"),
        "enabled_for_network_ids": record.get("enabled_for_network_ids"),
    }
    if "_error" in global_cfg:
        v2: dict[str, Any] | None = {"read_error": global_cfg["_error"]}
    elif "mdns_enabled_for" in global_cfg:
        v2 = {
            "enabled_for": global_cfg.get("mdns_enabled_for"),
            "enabled_for_network_ids": global_cfg.get("mdns_enabled_for_network_ids"),
        }
    else:
        v2 = None

    agree = _coverage_agreement(v2, mirror, flags)
    view: dict[str, Any] = {
        "global_config": v2,
        "setting_mirror": mirror,
        "per_network_flags": flags,
        "sources_agree": agree,
    }
    if agree is None:
        view["note"] = (
            "Coverage cannot be compared: fewer than two sources reported which "
            "networks mDNS covers. Check from a client (for example `dns-sd -B _smb._tcp local.`)."
        )
    elif not agree:
        view["note"] = (
            "The controller's mDNS network sources disagree. Which networks are "
            "really covered is best checked from a client (for example "
            "`dns-sd -B _smb._tcp local.` on a Mac in another network)."
        )
    return view


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_mdns_settings", mutates=False, risk="low")
    async def get_mdns_settings(controller: str = "default") -> str:
        """Show the gateway's mDNS proxy (Multicast DNS reflector) settings.

        Side effects: None (read-only).

        Returns ``mode`` (``auto``, ``all`` or ``custom``) with
        ``mode_meaning``, ``custom_services_in_effect`` (true only in
        ``custom`` mode), ``predefined_services`` (codes such as
        ``apple_airPlay``, ``google_chromecast``, ``printers``),
        ``custom_services`` (``{"name", "address"}`` entries such as
        ``_home-assistant._tcp.local``), and ``networks``: the coverage as the v2
        global network config (``global_config``, null on controllers
        without it), the setting's own mirror (``setting_mirror``) and each
        LAN's ``mdns_enabled`` flag (``per_network_flags``) report it, with
        ``sources_agree`` (``null`` when coverage cannot be compared) and a
        ``note`` when they disagree.

        Use ``set_mdns_services`` to add or remove a custom service type.

        Example: get_mdns_settings(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            record = await backend.get_setting(SETTING_KEY)
            if not record:
                return err(
                    "The controller returned no 'mdns' setting record. This "
                    "controller version may not have an mDNS proxy setting."
                )
            networks = await _network_view(backend, record)
        except UniFiError as exc:
            logger.exception("get_mdns_settings failed")
            return err(str(exc))
        return format_json({**_service_view(record), "networks": networks})

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("set_mdns_services", mutates=True, risk="high")
    async def set_mdns_services(
        add: list[str] | None = None,
        remove: list[str] | None = None,
        switch_to_custom: bool = False,
        controller: str = "default",
        dry_run: bool = True,
    ) -> str:
        """Add or remove custom mDNS service types the gateway forwards between networks.

        Use it when a device advertises a service type the gateway's built-in
        list does not include (for example ``_home-assistant._tcp``) and clients on
        another network cannot discover it.

        Side effects:
        - Every existing custom service and every predefined service is
          kept. The custom list is recomputed from the record as it reads at
          apply time: (current - remove) + add.
        - Custom services are only used in ``custom`` mode. In ``auto`` mode
          an ``add`` is refused unless ``switch_to_custom=True``, which sets
          ``mode="custom"`` and keeps every predefined service listed now.
          ``all`` mode, or a mode this tool does not know, is refused.
        - Does not change which networks mDNS covers.
        - Defaults to ``dry_run=True``, which returns the full before and
          after state and writes nothing. With ``dry_run=False``, by default
          (``MCP_UNIFI_APPROVAL=token``) this returns a confirmation token for
          ``confirm_destructive_action``; with ``MCP_UNIFI_APPROVAL=elicit``
          (opt-in) the person is shown the change and asked through the MCP
          client, and it is written once they approve.
        - The write is read back; a controller that answers ok without
          storing the change yields an error with the stored state.

        Idempotent: adding a service already listed changes nothing.

        Returns, for a dry run: ``before``, ``after`` (each with ``mode``,
        ``predefined_services``, ``custom_services``), ``patch`` and
        ``summary``. On apply: ``applied``, ``verified`` and ``current``.

        Example: set_mdns_services(add=["_home-assistant._tcp"], switch_to_custom=True)

        Args:
            add: Service types to forward, as ``_name._tcp`` or
                ``_name._udp`` (``.local`` optional). Stored as
                ``_name._tcp.local`` with display name ``name``.
            remove: Custom service types to stop forwarding, same form. Each
                must be in the current custom list. Predefined services are
                not removed by this tool.
            switch_to_custom: Allow changing ``mode`` from ``auto`` to
                ``custom`` so custom services take effect.
            controller: Name of the UniFi controller to target.
            dry_run: Preview only (default ``True``).
        """
        add_list = [a.strip() for a in add or []]
        remove_list = [r.strip() for r in remove or []]
        if not add_list and not remove_list:
            return err("No changes requested. Pass at least one service in add or remove.")
        if len(add_list) + len(remove_list) > MAX_SERVICES_PER_CALL:
            return err(f"At most {MAX_SERVICES_PER_CALL} services per call.")
        bad = [s for s in add_list + remove_list if not _SERVICE_RE.match(s.lower())]
        if bad:
            return err(
                f"Not a service type: {bad}. Expected '_name._tcp' or '_name._udp' "
                "(for example '_home-assistant._tcp')."
            )
        overlap = {service_key(a) for a in add_list} & {service_key(r) for r in remove_list}
        if overlap:
            return err(f"The same service is in both add and remove: {sorted(overlap)}.")

        try:
            backend = resolve_backend(registry, controller)
            current = await backend.get_setting(SETTING_KEY)
        except UniFiError as exc:
            logger.exception("set_mdns_services read failed")
            return err(str(exc))
        if not current:
            return err("The controller returned no 'mdns' setting record. Nothing was written.")

        patch, problem = plan_services(current, add_list, remove_list, switch_to_custom)
        if problem is not None or patch is None:
            return err(problem or "Nothing to write.")

        summary = _summary(add_list, remove_list, patch, str(current.get("mode", "")))
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "setting_key": SETTING_KEY,
                    "before": _service_view(current),
                    "after": _service_view(_after(current, patch)),
                    "patch": patch,
                    "summary": summary,
                }
            )
        if not patch:
            return format_json(
                {"applied": {}, "summary": summary, "current": _service_view(current)}
            )

        async def _execute() -> str:
            async with _write_lock(backend):
                return await _apply()

        async def _apply() -> str:
            # Recompute from a fresh read (failure mode 2): the preview's
            # list may be five minutes old.
            try:
                fresh = await backend.get_setting(SETTING_KEY)
            except UniFiError as exc:
                logger.exception("set_mdns_services confirm re-read failed")
                return err(str(exc))
            if not fresh:
                return err(
                    "The 'mdns' setting record is gone at confirm time. Nothing was written."
                )
            fresh_patch, fresh_problem = plan_services(
                fresh, add_list, remove_list, switch_to_custom
            )
            if fresh_problem is not None or fresh_patch is None:
                return err(fresh_problem or "Nothing to write.")
            if fresh_patch.get("mode") != patch.get("mode"):
                # The mode change the person approved (or its absence) no
                # longer matches what would be written: someone changed the
                # mode since the preview. Never apply an unshown mode change.
                return err(
                    "The gateway's mDNS mode changed since the preview (now "
                    f"{fresh.get('mode')!r}), so this change no longer matches what "
                    "was approved. Nothing was written; preview it again."
                )
            if not fresh_patch:
                return format_json(
                    {"applied": {}, "summary": "Already in place.", "current": _service_view(fresh)}
                )
            intended = _after(fresh, fresh_patch)
            try:
                await backend.set_setting(SETTING_KEY, fresh_patch)
                stored = await backend.get_setting(SETTING_KEY)
            except UniFiError as exc:
                logger.exception("set_mdns_services write failed")
                return err(str(exc))
            problems = _verify(stored, intended)
            if problems:
                return err(
                    "The controller accepted the mDNS write but the stored setting "
                    f"does not match: {'; '.join(problems)}. Stored state: "
                    f"{_service_view(stored)}"
                )
            return format_json(
                {
                    "setting_key": SETTING_KEY,
                    "applied": fresh_patch,
                    "verified": True,
                    "current": _service_view(stored),
                }
            )

        pending = get_pending_actions().put(
            action="set_mdns_services",
            controller=controller,
            resource={"setting_key": SETTING_KEY, "patch": patch, "summary": summary},
            executor=_execute,
        )
        return format_preview_envelope(pending)


def _summary(add: list[str], remove: list[str], patch: dict[str, Any], mode: str = "") -> str:
    if not patch:
        return "No change: every service to add is already listed."
    parts = []
    if patch.get("mode") == "custom":
        parts.append("switch mDNS mode from auto to custom (predefined services kept)")
    if add:
        parts.append(f"forward {sorted(_canonical(a) for a in add)}")
    if remove:
        parts.append(f"stop forwarding {sorted(_canonical(r) for r in remove)}")
    text = "Would " + ", ".join(parts)
    if mode == "auto" and patch.get("mode") != "custom":
        text += " (no effect on forwarding while the mode is 'auto')"
    return text


__all__ = ["plan_services", "register", "service_key"]
