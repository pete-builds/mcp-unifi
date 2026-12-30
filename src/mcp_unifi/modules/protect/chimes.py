"""Chime tools: which chimes ring for which doorbell, and how they sound.

A chime record holds ``ringSettings``: one entry per paired doorbell with
``cameraId``, ``ringtoneId``, ``volume`` (0-100) and ``repeatTimes`` (1-6).
Field names and ranges follow the ``uiprotect`` library, not a console this
project has run against. ``PATCH /chimes/{id}`` replaces the list, so a write
sends every entry back, under the controller's write lock.

Ringtone names come from the internal API's ``bootstrap``. The Integration API
does not list them; there only the ids already in use are visible.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import READ_ONLY, WRITE_IDEMPOTENT
from mcp_unifi.backends import write_lock
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules._params import ChimeRepeats, ChimeVolume
from mcp_unifi.modules.network._common import format_json, make_err
from mcp_unifi.redaction import redact

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry
    from mcp_unifi.models import UniFiRecord

logger = logging.getLogger("mcp_unifi.protect.chimes")

#: What ``list_chimes`` keeps of a chime record. A field the console did not
#: send is left out.
CHIME_FIELDS: tuple[str, ...] = (
    "id",
    "name",
    "state",
    "isConnected",
    "cameraIds",
    "ringSettings",
)
RINGTONE_FIELDS: tuple[str, ...] = ("id", "name", "isDefault")


def _ring_settings(chime: UniFiRecord) -> list[dict[str, Any]]:
    entries = chime.get("ringSettings")
    return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_chimes", mutates=False, risk="low")
    async def list_chimes(controller: str = "default") -> str:
        """List Protect chimes, their ring settings, and the available ringtones.

        Side effects: None (read-only).

        Returns ``chimes`` (``id``, ``name``, ``cameraIds``, and
        ``ringSettings`` per doorbell: ``cameraId``, ``ringtoneId``, ``volume``,
        ``repeatTimes``) and ``ringtones`` (``id``, ``name``, ``isDefault``).
        ``ringtones`` is null, with a ``note``, when the API does not list them.

        Example: list_chimes(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller, "protect")
            chimes = await backend.list_chimes()
        except UniFiError as exc:
            logger.exception("list_chimes failed")
            return err(str(exc))
        result: dict[str, Any] = {
            "chimes": [{k: c[k] for k in CHIME_FIELDS if k in c} for c in chimes]
        }
        # The chimes are still useful when the ringtone names cannot be read.
        try:
            ringtones = await backend.list_ringtones()
            note = "This Protect API does not list ringtones; ids in use are in ringSettings."
        except UniFiError as exc:
            logger.warning("list_chimes could not read the ringtones")
            ringtones, note = None, f"Ringtones could not be read: {exc}"
        if ringtones is None:
            result.update(ringtones=None, note=note)
        else:
            result["ringtones"] = [{k: r[k] for k in RINGTONE_FIELDS if k in r} for r in ringtones]
        return format_json(redact(result))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("set_chime_ring", mutates=True, risk="high")
    async def set_chime_ring(
        chime_id: str,
        camera_id: str = "",
        ringtone_id: str = "",
        volume: ChimeVolume | None = None,
        repeat_times: ChimeRepeats | None = None,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Set a chime's ringtone, volume, or repeats for its doorbells.

        Mutates controller state (``dry_run=True`` previews, with the current
        value): ``volume=0`` silences the chime, so a visitor may go unnoticed.
        Settings you leave out keep their value. Read ``list_chimes`` first for
        the ids. Does not play the sound.

        Example: set_chime_ring(chime_id="66a...", ringtone_id="66b...", volume=60)

        Args:
            chime_id: Chime ``id``.
            camera_id: Change only this paired doorbell. Empty (default) changes
                every paired doorbell.
            ringtone_id: Ringtone ``id``.
            volume: Percent, 0-100.
            repeat_times: How often the tone plays per ring, 1-6.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        changes: dict[str, Any] = {}
        if ringtone_id:
            changes["ringtoneId"] = ringtone_id
        if volume is not None:
            if not 0 <= volume <= 100:
                return err(f"volume {volume} out of range (0-100)")
            changes["volume"] = volume
        if repeat_times is not None:
            if not 1 <= repeat_times <= 6:
                return err(f"repeat_times {repeat_times} out of range (1-6)")
            changes["repeatTimes"] = repeat_times
        if not changes:
            return err("set_chime_ring requires at least one of ringtone_id, volume, repeat_times")
        try:
            backend = resolve_backend(registry, controller, "protect")
            async with write_lock(backend):
                chime = await backend.get_chime(chime_id)
                if chime is None:
                    return err(f"chime {chime_id} not found")
                before = _ring_settings(chime)
                if not before:
                    return err(
                        f"chime {chime_id} reports no ring settings: pair it with a doorbell "
                        "in the Protect app first"
                    )
                if camera_id and all(e.get("cameraId") != camera_id for e in before):
                    return err(f"camera {camera_id} is not paired with chime {chime_id}")
                after = [
                    {**e, **changes} if not camera_id or e.get("cameraId") == camera_id else e
                    for e in before
                ]
                # Protect requires a ringtone on every entry of the list.
                unset = [str(e.get("cameraId")) for e in after if not e.get("ringtoneId")]
                if unset:
                    return err(
                        f"no ringtone is set for camera {', '.join(unset)}, and Protect refuses "
                        "ring settings without one: pass ringtone_id"
                    )
                if ringtone_id:
                    ringtones = await backend.list_ringtones()
                    if ringtones is not None and all(r.get("id") != ringtone_id for r in ringtones):
                        return err(f"ringtone {ringtone_id} not found: use an id from list_chimes")
                if dry_run:
                    return format_json(
                        redact(
                            {
                                "dry_run": True,
                                "controller": controller,
                                "would_update": {
                                    "chime_id": chime_id,
                                    "before": before,
                                    "after": after,
                                },
                                "summary": f"Would set {', '.join(changes)} on chime {chime_id}",
                            }
                        )
                    )
                updated = await backend.update_chime(chime_id, {"ringSettings": after})
            if updated is None:
                return err(f"chime {chime_id} not found")
            stored = {e.get("cameraId"): e for e in _ring_settings(updated)}
            missed = [
                f"{k} for camera {e.get('cameraId')}"
                for e in after
                for k, v in e.items()
                if stored.get(e.get("cameraId"), {}).get(k) != v
            ]
            if missed:
                return err(
                    "Protect accepted the request, but the chime record does not show "
                    f"{', '.join(missed)} as requested, so the change is not confirmed. "
                    "Check the chime in the Protect app."
                )
            return format_json(
                redact({"updated": True, "chime_id": chime_id, "before": before, "after": after})
            )
        except UniFiError as exc:
            logger.exception("set_chime_ring failed", extra={"chime_id": chime_id})
            return err(str(exc))


__all__ = ["register"]
