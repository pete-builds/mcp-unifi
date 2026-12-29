"""Shared helpers for the network module's per-resource files."""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Awaitable, Callable, Iterable
from typing import TYPE_CHECKING, Any

import anyio
import anyio.lowlevel

from mcp_unifi.clients.errors import UniFiError
from mcp_unifi.config import Settings
from mcp_unifi.redaction import redact
from mcp_unifi.responses import dumps_minified
from mcp_unifi.untrusted import neutralize_untrusted_text

if TYPE_CHECKING:
    from mcp_unifi.backends import Backend
    from mcp_unifi.models import UniFiRecord


logger = logging.getLogger("mcp_unifi.network.common")


async def finish_once_started(apply: Callable[[], Awaitable[str]]) -> str:
    """Run a multi-step change to its end even if the caller goes away.

    A client timeout or a cancel arrives as a cancellation at the next
    ``await``. It is not a :class:`UniFiError`, so in the middle of a composite
    it skipped both the remaining steps and the rollback: an SSID was left
    broadcasting with no isolation rule, and nothing told the caller. A change
    already cancelled before it starts writes nothing. One that has started
    finishes or rolls back, and its result reaches the audit log. Every request
    has its own timeout, so this cannot hang.

    It does not cover the server process itself being stopped.
    """
    await anyio.lowlevel.checkpoint_if_cancelled()
    with anyio.CancelScope(shield=True):
        result = await apply()
    return result


async def created_private_id(
    lister: Callable[[], Awaitable[list[UniFiRecord]]], external_id: str
) -> str | None:
    """The private ``_id`` of a record known only by its Integration API id.

    For a rollback after :class:`CreatedButUnreadError`: by then the private
    API usually shows the record. ``None`` when it does not, or cannot be read.
    """
    try:
        for record in await lister():
            found = record.get("_id")
            if record.get("external_id") == external_id and isinstance(found, str) and found:
                return found
    except UniFiError as exc:
        logger.error(
            "rollback lookup failed", extra={"external_id": external_id, "error": str(exc)}
        )
    return None


def dump_json(data: object) -> str:
    """Serialise a payload to minified JSON **without** redacting it.

    Not for tool responses. The legitimate callers are
    :func:`~mcp_unifi.modules.network._pending.format_preview_envelope`, which
    has already run :func:`redact` and
    :func:`~mcp_unifi.untrusted.neutralize_untrusted_text` over everything
    except the preview ``token`` the caller must hand back to
    ``confirm_destructive_action``, and :func:`format_round_trip_json`. Every
    other tool response goes through :func:`format_json`.

    Minified by :func:`~mcp_unifi.responses.dumps_minified`: layout only, so
    the parsed value is exactly what the indented form parsed to.
    """
    return dumps_minified(data)


def format_json(data: object) -> str:
    """Serialise a tool response with sensitive keys redacted.

    This is the single serialiser every module's tools return through, so
    redaction is enforced here rather than left to each tool. Before this,
    ``redact`` ran only where a module remembered to call it, and the
    invariant "if it returns a controller record, it calls redact" was
    violated by 24 of the 84 Network tools a stub-mode sweep could call
    (``list_firewall_rules``, ``list_port_forwards``, ``list_routes``,
    ``audit_open_ports`` and the rest): none of those records carries a
    secret on today's firmware, which is exactly how the gap survived, and
    issue #124 showed a newer firmware adding secret-shaped fields to a
    record type that had none. Redacting at the serialiser means a record
    that grows a secret field is covered the day it appears, and a new tool
    is covered before its author thinks about it.

    The per-tool ``redact`` calls that already exist are harmless (the walk
    is idempotent) and stay as documentation of which records are known to
    carry secrets.

    After redaction, every string is passed through
    :func:`~mcp_unifi.untrusted.neutralize_untrusted_text`: controller text
    (device and client names, SSIDs, alarm messages) is written by whoever can
    name a device, so bidi controls, invisible characters and control
    characters are replaced and each string is capped in length. Same reason
    as redaction for doing it here: a new tool is covered before its author
    thinks about it. ADR 0013.
    """
    return dump_json(neutralize_untrusted_text(redact(data)))


def format_round_trip_json(data: object) -> str:
    """Serialise a response the caller must hand back unchanged: redacted only.

    For ``backup_config`` alone. Its envelope is the input of
    ``restore_config``, which matches records by name and writes field values
    back to the controller, so a rewritten name would plan a delete of the
    live record plus a create of a renamed copy, and a capped value would be
    restored cut. Controller text in it is therefore not neutralised (ADR
    0013). ``dump_json`` escapes every non-ASCII character, so no bidi or
    invisible character appears raw in the text block either way;
    ``tests/test_untrusted_text.py`` pins that.
    """
    return dump_json(redact(data))


def make_err(settings: Settings) -> Callable[[str], str]:
    """Return an ``err(msg)`` helper bound to the current settings.

    Tool error envelopes always include ``stub_mode`` so callers can tell
    which controller surface they're talking to. Keeping the helper inside the
    module avoids each tool re-importing the formatter.
    """

    def err(msg: str) -> str:
        return format_json({"error": msg, "stub_mode": settings.stub_mode})

    return err


def subnet_to_dhcp(
    subnet: str, dhcp_start_offset: int, dhcp_stop_offset: int
) -> tuple[str, str, str]:
    """Compute (gateway, dhcp_start, dhcp_stop) from a /24 subnet string.

    Only handles /24s — that is what create_iot_network templates produce.
    Callers can pass explicit dhcp_start/dhcp_stop to create_vlan instead.
    """
    base = subnet.split("/")[0].rsplit(".", 1)[0]
    return (
        f"{base}.1",
        f"{base}.{dhcp_start_offset}",
        f"{base}.{dhcp_stop_offset}",
    )


def check_composite_subnet(ip_subnet: str, dhcp_start: str, dhcp_stop: str) -> str | None:
    """Why a composite's subnet and DHCP range cannot be written, or ``None``.

    :func:`subnet_to_dhcp` is plain string slicing, so a template like
    ``10.0.{vlan_id}.0/24`` with ``vlan_id=300`` yields ``10.0.300.1/24``
    without complaint. This is the check that runs before any write.
    """
    try:
        iface = ipaddress.IPv4Interface(ip_subnet)
    except ValueError:
        return f"subnet {ip_subnet!r} is not a valid IPv4 subnet"
    for label, addr in (("dhcp_start", dhcp_start), ("dhcp_stop", dhcp_stop)):
        try:
            inside = ipaddress.IPv4Address(addr) in iface.network
        except ValueError:
            return f"{label} {addr!r} derived from subnet {ip_subnet!r} is not an IPv4 address"
        if not inside:
            return f"{label} {addr} falls outside subnet {iface.network}"
    return None


def subnet_to_network_form(subnet: str) -> str:
    """Return the network-address form of a subnet (``10.0.50.0/24``).

    Inverse of :func:`normalize_ip_subnet`. Firewall src/dst CIDR fields read
    cleaner in network form than gateway form (even though UniFi accepts
    either since CIDR is bit-masked). /24 only; other masks pass through
    unchanged.
    """
    if "/" not in subnet:
        return subnet
    host, _, mask = subnet.partition("/")
    if mask != "24":
        return subnet
    octets = host.split(".")
    if len(octets) != 4:
        return subnet
    if octets[3] != "0":
        octets[3] = "0"
        return f"{'.'.join(octets)}/{mask}"
    return subnet


def normalize_ip_subnet(subnet: str) -> str:
    """Normalize a subnet string to UniFi's ``<gateway-ip>/<mask>`` form.

    UniFi stores the gateway IP (the first usable host, ``.1`` for a /24)
    inside ``ip_subnet`` — not the network address. Callers who pass the
    network form (``10.0.50.0/24``) get auto-promoted to gateway form
    (``10.0.50.1/24``). Callers who already pass gateway form are returned
    unchanged. Anything that doesn't parse as ``host/mask`` is returned as-is
    and left for the controller to reject.

    Only /24-shaped strings are normalized for now; that matches the
    network-segmentation rollout (the only path that hits this helper) and
    avoids accidentally rewriting subnets the caller already crafted.
    """
    if "/" not in subnet:
        return subnet
    host, _, mask = subnet.partition("/")
    if mask != "24":
        return subnet
    octets = host.split(".")
    if len(octets) != 4:
        return subnet
    # ``0`` → network address, promote the last octet to ``1`` (gateway).
    if octets[3] == "0":
        octets[3] = "1"
        return f"{'.'.join(octets)}/{mask}"
    return subnet


async def resolve_default_ap_group(backend: Backend) -> list[str]:
    """Return ``[default_group._id]`` so ``create_wlan`` can default cleanly.

    UniFi controllers reject ``POST /rest/wlanconf`` with
    ``api.err.ApGroupMissing`` when ``ap_group_ids`` is absent. Every
    controller ships with a "default" AP group; this helper picks it via the
    ``attr_hidden_id == "default"`` marker, falling back to the first group
    if no marker is set. Returns an empty list when the controller returns
    no groups at all so the tool can surface a clear error instead of
    silently sending an empty list to UniFi.
    """
    groups: list[UniFiRecord] = await backend.list_ap_groups()
    if not groups:
        return []
    for group in groups:
        if isinstance(group, dict) and group.get("attr_hidden_id") == "default":
            gid = group.get("_id")
            if isinstance(gid, str):
                return [gid]
    # No "default"-marked group; fall back to the first group with an _id.
    for group in groups:
        if isinstance(group, dict):
            gid = group.get("_id")
            if isinstance(gid, str):
                return [gid]
    return []


# ---------------------------------------------------------------------------
# Network references: ``_id`` or ``legacy_id``
# ---------------------------------------------------------------------------


class NetworkRefError(ValueError):
    """A network reference that names more than one network.

    Raised by :func:`find_network` instead of picking one. A reference that
    names no network is not an error there (it returns ``None``); the caller
    decides what an unknown reference means.
    """


def network_refs(network: object) -> tuple[str, ...]:
    """Every id a network record answers to: its ``_id``, then its ``legacy_id``.

    On UniFi Network 11 a network's ``_id`` is a UUID and its old 24-hex
    ObjectId is kept as ``legacy_id``. Records written before the migration
    still point at the network by that legacy id: on the maintainer's
    gateway 5 of 6 static leases store ``network_id`` as the legacy id
    (Network 11.0.99, probed 2026-11-27), and the issue #219 reporter saw the
    same on a UDM-SE (Network 11.1.47). A reference in either form names the
    same network.
    """
    if not isinstance(network, dict):
        return ()
    out: list[str] = []
    for key in ("_id", "legacy_id"):
        value = network.get(key)
        if isinstance(value, str) and value and value not in out:
            out.append(value)
    return tuple(out)


def find_network(networks: Iterable[object], ref: object) -> UniFiRecord | None:
    """The network whose ``_id`` or ``legacy_id`` equals ``ref``, exactly.

    ``None`` when ``ref`` is empty or not a string, or when no network
    carries it. Raises :class:`NetworkRefError` when two different networks
    (different ``_id``) both carry it, rather than guessing which one was
    meant. This is the one place a lease's, client's or honeypot's
    ``network_id`` is resolved to a network; nothing else compares a stored
    reference with a network ``_id`` directly.
    """
    if not isinstance(ref, str) or not ref:
        return None
    matches: list[UniFiRecord] = []
    for network in networks:
        if not isinstance(network, dict) or ref not in network_refs(network):
            continue
        if not any(m.get("_id") == network.get("_id") for m in matches):
            matches.append(network)
    if len(matches) > 1:
        names = ", ".join(repr(m.get("name") or m.get("_id")) for m in matches)
        raise NetworkRefError(f"network reference {ref!r} matches more than one network ({names})")
    return matches[0] if matches else None


def same_network(networks: Iterable[object], a: object, b: object) -> bool:
    """True when references ``a`` and ``b`` name the same network.

    Equal non-empty strings always do. Otherwise both must resolve, through
    :func:`find_network`, to the same record: a lease storing a network's
    legacy id and a caller passing that network's UUID ``_id`` are the same
    binding, not a change. An unknown or ambiguous reference is never the
    same as anything but itself.
    """
    if isinstance(a, str) and a and a == b:
        return True
    pool = list(networks)
    try:
        net_a = find_network(pool, a)
        net_b = find_network(pool, b)
    except NetworkRefError:
        return False
    return net_a is not None and net_b is not None and net_a.get("_id") == net_b.get("_id")


async def resolve_network_ref(backend: Backend, ref: str) -> tuple[UniFiRecord, list[UniFiRecord]]:
    """Resolve a caller's network reference (``_id`` or ``legacy_id``) for a write.

    Returns ``(network, every_network)`` so the caller can compare a stored
    reference without reading the list twice. Raises :class:`NetworkRefError`
    for a reference that names no network or more than one, so a write never
    goes out with a network id the controller does not have.
    """
    networks = [n for n in await backend.list_networks() if isinstance(n, dict)]
    network = find_network(networks, ref)
    if network is None or not isinstance(network.get("_id"), str):
        raise NetworkRefError(
            f"network {ref!r} not found: pass the _id or legacy_id of a network from list_networks"
        )
    return network, networks


async def upsert_dhcp_lease(backend: Backend, payload: dict[str, Any]) -> UniFiRecord:
    """Make the reservation in ``payload`` exist, whether or not the MAC is known.

    ``POST /rest/user`` answers ``api.err.MacUsed`` for any MAC the controller
    already holds a user record for, which is every client that has ever
    connected and every lease whose reservation was cleared (clearing keeps
    the record, issue #124 item 3). Callers whose intent is "this reservation
    should exist" (``restore_config``, ``provision_homelab_service``) resolve
    the existing record and PUT to it, and create only when the MAC is new.
    ``create_static_dhcp_lease`` deliberately does not use this: it reports
    ``MacUsed`` with a pointer to ``update_static_dhcp_lease`` instead, so an
    agent learns which record it is touching.
    """
    existing = await backend.find_user_by_mac(str(payload.get("mac", "")))
    if existing is not None and isinstance(existing.get("_id"), str):
        return await backend.update_dhcp_lease(existing["_id"], {**payload, "use_fixedip": True})
    return await backend.create_dhcp_lease(payload)


# ---------------------------------------------------------------------------
# Zone-Based Firewall helpers (shared by audit_open_ports and drift)
# ---------------------------------------------------------------------------

#: Lowercased ``zone_key`` values the controller uses for the internet-facing
#: zone. UniFi names that zone "External" in the UI; ``wan`` is the key seen
#: in captured records.
_WAN_ZONE_KEYS: frozenset[str] = frozenset({"wan", "external"})

#: Lowercased zone names that front the public internet, for controllers
#: whose WAN zone carries no ``zone_key`` or has been renamed. "External" is
#: the controller's own default name (captured 2026-09-07 readback); "WAN"
#: and "Internet" cover renames.
_WAN_ZONE_NAMES: frozenset[str] = frozenset({"wan", "external", "internet"})


def zone_names_by_id(zones: list[Any]) -> dict[str, str]:
    """Map ``zone._id`` to a display name (``name``, else ``zone_key``)."""
    out: dict[str, str] = {}
    for zone in zones:
        if not isinstance(zone, dict) or not zone.get("_id"):
            continue
        out[str(zone["_id"])] = str(zone.get("name") or zone.get("zone_key") or "")
    return out


def wan_zone_ids(zones: list[Any]) -> set[str]:
    """Ids of every Zone-Based Firewall zone that faces the internet.

    ``zone_key`` is the controller's own marker and is checked first. The
    name fallback covers a record with no key and the default "External"
    label the UI shows. An empty result on a site that has policies means
    "could not classify", and the callers say so rather than reporting a
    clean WAN.
    """
    out: set[str] = set()
    for zone in zones:
        if not isinstance(zone, dict) or not zone.get("_id"):
            continue
        key = str(zone.get("zone_key") or "").lower()
        name = str(zone.get("name") or "").lower()
        if key in _WAN_ZONE_KEYS or name in _WAN_ZONE_NAMES:
            out.add(str(zone["_id"]))
    return out
