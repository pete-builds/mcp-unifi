"""Lighting tools: status LEDs, Etherlighting port lights, and touchscreens.

Two places hold these settings, both probed read-only on a UDM-SE:

* The device record. ``led_override`` (``default``, ``on``, ``off``),
  ``led_override_color`` (``#rrggbb``) and ``led_override_color_brightness``
  (0-100) set the status LED. ``ether_lighting`` (``mode``, ``behavior``,
  ``brightness`` 1-100, and on some versions ``led_mode``) sets the port lights
  of an Etherlighting switch; other switches leave it out or send ``{}``.
  A missing LED field does not mean there is no LED: of two USW-Flex on one
  site, only the one whose LED had been set reported ``led_override``.
* The site setting ``ether_lighting``. ``speed_defaults`` and
  ``network_defaults`` are the controller's palette, ``speed_overrides`` and
  ``network_overrides`` the site's changes to it. Each entry is
  ``{"key", "raw_color_hex"}``: no ``#``, and the key is a link speed
  (``GbE``) or a network ``_id`` (``none`` for no network).

Touchscreens (``lcm``) follow the same split. The site setting ``lcm`` holds the
defaults. A switch with a screen reports ``lcm_brightness``, and its own
brightness and idle timeout count only with ``lcm_brightness_override`` or
``lcm_idle_timeout_override`` set. Network 11.1.65 drops the brightness from the
write that turns its flag on, and stores it when the same write is sent again.

The object and the lists are written back whole, so each write starts from a
fresh read under the controller's write lock, checks the stored values, and
reports a mismatch. ``led_mode``, and ``enabled`` and ``touch_event`` of the screen
defaults, have not been written on a real console.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import READ_ONLY, WRITE_IDEMPOTENT
from mcp_unifi.backends import write_lock
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules._params import (
    EtherlightingBehavior,
    EtherlightingBrightness,
    EtherlightingLedMode,
    EtherlightingMode,
    LedBrightness,
    LedState,
    ScreenBrightness,
    ScreenIdleTimeout,
    ScreenRotation,
)
from mcp_unifi.modules.network._common import format_json, make_err
from mcp_unifi.modules.network.devices import _fetch_device

if TYPE_CHECKING:
    from collections.abc import Callable

    from fastmcp import FastMCP

    from mcp_unifi.backends import Backend
    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry
    from mcp_unifi.models import UniFiRecord

logger = logging.getLogger("mcp_unifi.network.lighting")

SETTING_KEY = "ether_lighting"
SCREEN_KEY = "lcm"
SCREEN_ROTATIONS: frozenset[int] = frozenset({0, 90, 180, 270})

LED_STATES: frozenset[str] = frozenset({"", "default", "on", "off"})
ETHERLIGHTING_MODES: frozenset[str] = frozenset({"", "speed", "network"})
ETHERLIGHTING_BEHAVIORS: frozenset[str] = frozenset({"", "steady", "breath"})
ETHERLIGHTING_LED_MODES: frozenset[str] = frozenset({"", "etherlighting", "standard"})

_COLOR_RE = re.compile(r"#?([0-9a-f]{6})\Z")
_NIGHT_RE = re.compile(r"((?:[01][0-9]|2[0-3]):[0-5][0-9])-((?:[01][0-9]|2[0-3]):[0-5][0-9])\Z")


def _hex(color: object) -> str | None:
    """``"#A252E3"`` or ``"a252e3"`` -> ``"a252e3"``; ``None`` if not a color."""
    match = _COLOR_RE.match(color.strip().lower()) if isinstance(color, str) else None
    return match.group(1) if match else None


def _comparable(value: object) -> object:
    """Colors compare without case or ``#``: the controller may change either."""
    return _hex(value) or value


def _mismatches(stored: dict[str, Any], wanted: dict[str, Any]) -> list[str]:
    return [k for k, v in wanted.items() if _comparable(stored.get(k)) != _comparable(v)]


def _not_confirmed(what: str, fields: list[str]) -> str:
    return (
        f"The controller accepted the write, but the stored {what} does not show "
        f"{', '.join(fields)} as requested, so the change is not confirmed. This model "
        "or version may not support it. Check it in the UniFi app."
    )


def _palette(record: UniFiRecord, kind: str, field: str) -> dict[str, str]:
    """``{key: "rrggbb"}`` from ``<kind>_defaults`` or ``<kind>_overrides``."""
    entries = record.get(f"{kind}_{field}")
    if not isinstance(entries, list):
        return {}
    colors: dict[str, str] = {}
    for entry in entries:
        color = _hex(entry.get("raw_color_hex")) if isinstance(entry, dict) else None
        if color is not None and isinstance(entry.get("key"), str):
            colors[entry["key"]] = color
    return colors


def _plan_colors(
    record: UniFiRecord, kind: str, changes: dict[str, str]
) -> tuple[list[dict[str, Any]], str | None]:
    """The whole new override list for ``kind``, or a reason to refuse."""
    known = {**_palette(record, kind, "defaults"), **_palette(record, kind, "overrides")}
    unknown = sorted(set(changes) - set(known))
    if unknown:
        return [], f"unknown {kind} key {unknown}: use one of {sorted(known)}"
    wanted: dict[str, str | None] = {}
    for key, color in changes.items():
        if color.strip().lower() == "default":
            wanted[key] = None
            continue
        parsed = _hex(color)
        if parsed is None:
            return [], f"invalid color {color!r} for {key}: use '#rrggbb' or 'default'"
        wanted[key] = parsed
    current = record.get(f"{kind}_overrides")
    # Entries that are not being changed go back exactly as they were read.
    kept = [
        e
        for e in (current if isinstance(current, list) else [])
        if not (isinstance(e, dict) and e.get("key") in wanted)
    ]
    return kept + [{"key": k, "raw_color_hex": c} for k, c in wanted.items() if c], None


def _colors_view(record: UniFiRecord, kind: str) -> list[dict[str, Any]]:
    defaults = _palette(record, kind, "defaults")
    overrides = _palette(record, kind, "overrides")
    return [
        {
            "key": key,
            "color": f"#{overrides.get(key, defaults.get(key))}",
            "default": f"#{defaults[key]}" if key in defaults else None,
            "overridden": key in overrides,
        }
        for key in {**defaults, **overrides}
    ]


async def _write(
    backend: Backend, device_mac: str, device_id: str, after: dict[str, Any]
) -> list[str] | str:
    """Write ``after``; return the fields that were not stored, or an error."""
    updated = await backend.update_device(device_id, after)
    if updated is None:
        # The controller can accept a write and answer with no record.
        fetched = await _fetch_device(backend, device_mac)
        if isinstance(fetched, str):
            return fetched
        updated = fetched[0]
    missed: list[str] = []
    for field, value in after.items():
        if isinstance(value, dict):
            stored = updated.get(field)
            inner = stored if isinstance(stored, dict) else {}
            missed += [f"{field}.{k}" for k in _mismatches(inner, value)]
        else:
            missed += _mismatches(updated, {field: value})
    return missed


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    async def _update_device(
        action: str,
        device_mac: str,
        controller: str,
        dry_run: bool,
        plan: Callable[[UniFiRecord], tuple[dict[str, Any], dict[str, Any]] | str],
        note_unset: bool = True,
        resend: bool = False,
    ) -> str:
        """Read a device, plan a patch, write it, and check what was stored.

        ``plan`` returns ``(before, after)``, two dicts of the same device
        fields, or the reason to refuse. ``note_unset`` warns about fields the
        device never reported. ``resend`` repeats a write that was not stored, once.
        """
        try:
            backend = resolve_backend(registry, controller)
            async with write_lock(backend):
                fetched = await _fetch_device(backend, device_mac)
                if isinstance(fetched, str):
                    return err(fetched)
                device, device_id = fetched
                planned = plan(device)
                if isinstance(planned, str):
                    return err(planned)
                before, after = planned
                unset = [k for k in after if note_unset and before[k] is None]
                note = (
                    {
                        "note": f"The device did not report {', '.join(unset)} before. Either it "
                        "was never set or this model has no such feature: check the device."
                    }
                    if unset
                    else {}
                )
                if dry_run:
                    return format_json(
                        {
                            "dry_run": True,
                            "controller": controller,
                            "would_apply": {
                                "action": action,
                                "device_mac": device_mac,
                                "before": before,
                                "after": after,
                            },
                            "summary": f"Would update {', '.join(after)} on {device_mac}",
                            **note,
                        }
                    )
                missed = await _write(backend, device_mac, device_id, after)
                if isinstance(missed, list) and missed and resend:
                    missed = await _write(backend, device_mac, device_id, after)
            if isinstance(missed, str):
                return err(missed)
            if missed:
                return err(_not_confirmed("device record", missed))
            return format_json(
                {"updated": True, "mac": device_mac, "before": before, "after": after, **note}
            )
        except UniFiError as exc:
            logger.exception("%s failed", action, extra={"mac": device_mac})
            return err(str(exc))

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("set_device_led", mutates=True, risk="medium")
    async def set_device_led(
        device_mac: str,
        state: LedState = "",
        color: str = "",
        brightness: LedBrightness | None = None,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Set a device's status LED: on or off, color, brightness.

        Mutates controller state (``dry_run=True`` previews, with the current
        value): the light only, no traffic impact. Settings you leave out keep
        their value. A ``note`` warns when the device never reported the setting:
        the model may lack that light. For switch port lights use
        ``set_etherlighting``.

        Example: set_device_led(device_mac="aa:bb:cc:00:00:02", state="on", color="#0000ff")

        Args:
            device_mac: Device MAC address (from ``list_devices``).
            state: ``"on"``, ``"off"``, or ``"default"`` to follow the site setting.
            color: ``"#rrggbb"``.
            brightness: Percent, 0-100.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        patch: dict[str, Any] = {}
        state_key = state.strip().lower()
        if state_key not in LED_STATES:
            return err(f"invalid state {state!r}: use on, off, or default")
        if state_key:
            patch["led_override"] = state_key
        if color:
            parsed = _hex(color)
            if parsed is None:
                return err(f"invalid color {color!r}: use '#rrggbb'")
            patch["led_override_color"] = f"#{parsed}"
        if brightness is not None:
            if not 0 <= brightness <= 100:
                return err(f"brightness {brightness} out of range (0-100)")
            patch["led_override_color_brightness"] = brightness
        if not patch:
            return err("set_device_led requires at least one of state, color, brightness")

        def plan(device: UniFiRecord) -> tuple[dict[str, Any], dict[str, Any]] | str:
            return {k: device.get(k) for k in patch}, patch

        return await _update_device("set_device_led", device_mac, controller, dry_run, plan)

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("set_etherlighting", mutates=True, risk="medium")
    async def set_etherlighting(
        device_mac: str,
        mode: EtherlightingMode = "",
        behavior: EtherlightingBehavior = "",
        brightness: EtherlightingBrightness | None = None,
        led_mode: EtherlightingLedMode = "",
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Set the Etherlighting port lights of one switch.

        Mutates controller state (``dry_run=True`` previews, with the current
        value): the lights only, no traffic impact. Settings you leave out keep
        their value. Refused on a device without Etherlighting. The colors are
        site-wide: ``set_etherlighting_colors``.

        Example: set_etherlighting(device_mac="aa:bb:cc:00:00:03", mode="network", brightness=60)

        Args:
            device_mac: Switch MAC address (from ``list_devices``).
            mode: Color ports by link ``"speed"`` or by ``"network"``.
            behavior: ``"steady"`` or ``"breath"`` (pulsing).
            brightness: Percent, 1-100.
            led_mode: ``"etherlighting"``, or ``"standard"`` for plain port LEDs.
                Not every version supports it.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        changes: dict[str, Any] = {}
        for name, value, allowed in (
            ("mode", mode, ETHERLIGHTING_MODES),
            ("behavior", behavior, ETHERLIGHTING_BEHAVIORS),
            ("led_mode", led_mode, ETHERLIGHTING_LED_MODES),
        ):
            key = value.strip().lower()
            if key not in allowed:
                return err(f"invalid {name} {value!r}: use one of {sorted(allowed - {''})}")
            if key:
                changes[name] = key
        if brightness is not None:
            if not 1 <= brightness <= 100:
                return err(f"brightness {brightness} out of range (1-100)")
            changes["brightness"] = brightness
        if not changes:
            return err(
                "set_etherlighting requires at least one of mode, behavior, brightness, led_mode"
            )

        def plan(device: UniFiRecord) -> tuple[dict[str, Any], dict[str, Any]] | str:
            current = device.get(SETTING_KEY)
            if not isinstance(current, dict) or not current:
                return f"device {device_mac} does not report Etherlighting, so it was not set"
            return {SETTING_KEY: dict(current)}, {SETTING_KEY: {**current, **changes}}

        return await _update_device("set_etherlighting", device_mac, controller, dry_run, plan)

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_etherlighting_colors", mutates=False, risk="low")
    async def get_etherlighting_colors(controller: str = "default") -> str:
        """Show the site's Etherlighting colors per link speed and per network.

        Side effects: None (read-only).

        Returns ``speed`` and ``network`` lists of ``{"key", "color", "default",
        "overridden"}``; network entries also carry the network's ``name``.

        Example: get_etherlighting_colors(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            record = await backend.get_setting(SETTING_KEY)
            if not record:
                return err("The controller returned no 'ether_lighting' setting record.")
            names = {n.get("_id"): n.get("name") for n in await backend.list_networks()}
        except UniFiError as exc:
            logger.exception("get_etherlighting_colors failed")
            return err(str(exc))
        network = [{**c, "name": names.get(c["key"])} for c in _colors_view(record, "network")]
        return format_json({"speed": _colors_view(record, "speed"), "network": network})

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("set_etherlighting_colors", mutates=True, risk="medium")
    async def set_etherlighting_colors(
        speed: dict[str, str] | None = None,
        network: dict[str, str] | None = None,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Set the site's Etherlighting colors per link speed or per network.

        Mutates controller state (``dry_run=True`` previews, with the current
        value): port light colors on every Etherlighting switch of the site, no
        traffic impact. Keys you leave out keep their color. Read
        ``get_etherlighting_colors`` first for the valid keys.

        Port LEDs do not match hex codes on a screen. Saturated colors look best;
        blue mixed into green reads as mint; red and orange look alike, and so do
        pink and violet. Give the most distinct colors to the link speeds in use.

        Example: set_etherlighting_colors(speed={"10GbE": "#ff0000", "GbE": "default"})

        Args:
            speed: Link speed key to ``"#rrggbb"``, or to ``"default"`` to drop the
                site's own color.
            network: Network ``_id`` (or ``"none"``) to a color, same values.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        requested = {k: v for k, v in (("speed", speed), ("network", network)) if v}
        if not requested:
            return err("set_etherlighting_colors requires at least one color in speed or network")
        try:
            backend = resolve_backend(registry, controller)
            async with write_lock(backend):
                record = await backend.get_setting(SETTING_KEY)
                if not record:
                    return err(
                        "The controller returned no 'ether_lighting' setting record. "
                        "Nothing was written."
                    )
                patch: dict[str, Any] = {}
                for kind, changes in requested.items():
                    overrides, problem = _plan_colors(record, kind, changes)
                    if problem is not None:
                        return err(problem)
                    patch[f"{kind}_overrides"] = overrides
                before = {kind: _colors_view(record, kind) for kind in requested}
                after = {kind: _colors_view({**record, **patch}, kind) for kind in requested}
                if dry_run:
                    return format_json(
                        {
                            "dry_run": True,
                            "controller": controller,
                            "setting_key": SETTING_KEY,
                            "before": before,
                            "after": after,
                            "summary": "Would set Etherlighting colors for "
                            + ", ".join(k for changes in requested.values() for k in changes),
                        }
                    )
                stored = await backend.set_setting(SETTING_KEY, patch)
        except UniFiError as exc:
            logger.exception("set_etherlighting_colors failed")
            return err(str(exc))
        missed = [
            f"{kind}_overrides"
            for kind in requested
            if _palette(stored, kind, "overrides") != _palette(patch, kind, "overrides")
        ]
        if missed:
            return err(_not_confirmed("setting", missed))
        return format_json({"updated": True, "before": before, "after": after})

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("set_device_screen", mutates=True, risk="medium")
    async def set_device_screen(
        device_mac: str,
        brightness: ScreenBrightness | None = None,
        idle_timeout: ScreenIdleTimeout | None = None,
        night_mode: str = "",
        rotation: ScreenRotation | None = None,
        follow_site: bool = False,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Set the touchscreen of one switch: brightness, timeout, night mode, rotation.

        Mutates controller state (``dry_run=True`` previews, with the current
        value): the screen only, no traffic impact. Settings you leave out keep
        their value. Refused on a device that reports no screen. For every
        screen of the site use ``set_screen_defaults``.

        Example: set_device_screen(device_mac="aa:bb:cc:00:00:03", brightness=40, rotation=180)

        Args:
            device_mac: Switch MAC address (from ``list_devices``).
            brightness: Percent, 1-100. Overrides the site default.
            idle_timeout: Seconds, 10-3600. Overrides the site default.
            night_mode: Hours as ``"22:00-08:00"``, or ``"off"``.
            rotation: Degrees: 0, 90, 180 or 270.
            follow_site: True returns brightness and idle_timeout to the site default.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        patch: dict[str, Any] = {}
        if follow_site:
            if brightness is not None or idle_timeout is not None:
                return err("follow_site cannot be combined with brightness or idle_timeout")
            patch = {"lcm_brightness_override": False, "lcm_idle_timeout_override": False}
        if brightness is not None:
            if not 1 <= brightness <= 100:
                return err(f"brightness {brightness} out of range (1-100)")
            patch |= {"lcm_brightness": brightness, "lcm_brightness_override": True}
        if idle_timeout is not None:
            if not 10 <= idle_timeout <= 3600:
                return err(f"idle_timeout {idle_timeout} out of range (10-3600)")
            patch |= {"lcm_idle_timeout": idle_timeout, "lcm_idle_timeout_override": True}
        if night_mode:
            hours = night_mode.strip().lower()
            match = _NIGHT_RE.match(hours)
            if match is None and hours != "off":
                return err(f"invalid night_mode {night_mode!r}: use 'HH:MM-HH:MM' or 'off'")
            begins, ends = match.groups() if match else ("", "")
            patch |= {"lcm_night_mode_begins": begins, "lcm_night_mode_ends": ends}
        if rotation is not None:
            if rotation not in SCREEN_ROTATIONS:
                return err(f"invalid rotation {rotation}: use 0, 90, 180 or 270")
            patch["lcm_orientation_override"] = rotation
        if not patch:
            return err(
                "set_device_screen requires at least one of brightness, idle_timeout, "
                "night_mode, rotation, follow_site"
            )

        def plan(device: UniFiRecord) -> tuple[dict[str, Any], dict[str, Any]] | str:
            if not any(k.startswith("lcm_") for k in device):
                return f"device {device_mac} does not report a screen, so it was not set"
            return {k: device.get(k) for k in patch}, patch

        return await _update_device(
            "set_device_screen",
            device_mac,
            controller,
            dry_run,
            plan,
            note_unset=False,
            resend=True,
        )

    @mcp.tool(annotations=WRITE_IDEMPOTENT)
    @audited("set_screen_defaults", mutates=True, risk="medium")
    async def set_screen_defaults(
        enabled: bool | None = None,
        brightness: ScreenBrightness | None = None,
        idle_timeout: ScreenIdleTimeout | None = None,
        touch: bool | None = None,
        controller: str = "default",
        dry_run: bool = False,
    ) -> str:
        """Set the site's touchscreen defaults: on or off, brightness, timeout, touch.

        Mutates controller state (``dry_run=True`` previews, with the current
        value): every switch screen of the site without its own setting, no
        traffic impact. Settings you leave out keep their value. For one switch
        use ``set_device_screen``.

        Example: set_screen_defaults(brightness=50, idle_timeout=120)

        Args:
            enabled: Turn the screens on or off.
            brightness: Percent, 1-100.
            idle_timeout: Seconds, 10-3600.
            touch: Whether the screens react to touch.
            controller: Name of the UniFi controller to target.
            dry_run: Preview the change without applying it.
        """
        if brightness is not None and not 1 <= brightness <= 100:
            return err(f"brightness {brightness} out of range (1-100)")
        if idle_timeout is not None and not 10 <= idle_timeout <= 3600:
            return err(f"idle_timeout {idle_timeout} out of range (10-3600)")
        requested = {
            "enabled": enabled,
            "brightness": brightness,
            "idle_timeout": idle_timeout,
            "touch_event": touch,
        }
        patch = {k: v for k, v in requested.items() if v is not None}
        if not patch:
            return err(
                "set_screen_defaults requires at least one of enabled, brightness, "
                "idle_timeout, touch"
            )
        try:
            backend = resolve_backend(registry, controller)
            async with write_lock(backend):
                record = await backend.get_setting(SCREEN_KEY)
                if not record:
                    return err(
                        "The controller returned no 'lcm' setting record. Nothing was written."
                    )
                before = {k: record.get(k) for k in patch}
                if dry_run:
                    return format_json(
                        {
                            "dry_run": True,
                            "controller": controller,
                            "setting_key": SCREEN_KEY,
                            "before": before,
                            "after": patch,
                            "summary": f"Would set screen defaults: {', '.join(patch)}",
                        }
                    )
                stored = await backend.set_setting(SCREEN_KEY, patch)
        except UniFiError as exc:
            logger.exception("set_screen_defaults failed")
            return err(str(exc))
        missed = _mismatches(stored, patch)
        if missed:
            return err(_not_confirmed("setting", missed))
        return format_json({"updated": True, "before": before, "after": patch})


__all__ = ["register"]
