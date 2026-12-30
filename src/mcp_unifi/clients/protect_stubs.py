"""Realistic stub responses for the UniFi Protect API.

Used when ``stub_mode=True``. Payload shapes mirror what UniFi Protect returns
for the ``/proxy/protect/api`` endpoints exercised by the Protect MCP tools.

Each :class:`ProtectStubState` instance is fully independent so tests and
controllers in stub mode have isolated state (the dispatcher follows the
same per-controller-state pattern used by :class:`StubState`).
"""

from __future__ import annotations

import copy
import time
import uuid
from collections import defaultdict, deque
from typing import Any

from mcp_unifi.clients.errors import UniFiError
from mcp_unifi.clients.ids import path_segment
from mcp_unifi.models import UniFiRecord


def _oid() -> str:
    """24-character hex string in the shape of a Mongo ObjectId."""
    return uuid.uuid4().hex[:24]


def _ts_ms() -> int:
    """Current epoch milliseconds (Protect uses ms timestamps everywhere)."""
    return int(time.time() * 1000)


# A minimal valid 1x1 JPEG. Used by both the snapshot and event-thumbnail
# stubs so callers can exercise base64 encoding without us shipping a real
# image fixture.
_TINY_JPEG = bytes(
    [
        0xFF,
        0xD8,
        0xFF,
        0xE0,
        0x00,
        0x10,
        0x4A,
        0x46,
        0x49,
        0x46,
        0x00,
        0x01,
        0x01,
        0x00,
        0x00,
        0x01,
        0x00,
        0x01,
        0x00,
        0x00,
        0xFF,
        0xD9,
    ]
)


def _seed_cameras() -> list[UniFiRecord]:
    now = _ts_ms()
    cam1_id = _oid()
    cam2_id = _oid()
    return [
        {
            "_id": cam1_id,
            "id": cam1_id,
            "name": "Front Door",
            "type": "camera",
            "model": "UVC-G4-DoorBell",
            "mac": "f4:e2:c6:00:00:10",
            "host": "192.168.1.10",
            "state": "CONNECTED",
            "isConnected": True,
            "isDoorbell": True,
            # Firmware fields as the internal Protect API sends them (shape
            # from uiprotect's sample camera); this one has an update waiting.
            "firmwareVersion": "4.69.55",
            "latestFirmwareVersion": "4.72.38",
            "isUpdating": False,
            "recordingSettings": {
                "mode": "motion",
                "prePaddingSecs": 4,
                "postPaddingSecs": 4,
                "retentionDurationMs": 604800000,
            },
            "privacyMask": {"enabled": False},
            "motionSettings": {"sensitivity": 50},
            "stats": {"rxBytes": 12345678, "txBytes": 987654},
            "lastMotion": now,
        },
        {
            "_id": cam2_id,
            "id": cam2_id,
            "name": "Backyard",
            "type": "camera",
            "model": "UVC-G4-Pro",
            "mac": "f4:e2:c6:00:00:11",
            "host": "192.168.1.11",
            "state": "CONNECTED",
            "isConnected": True,
            "isDoorbell": False,
            "firmwareVersion": "4.72.38",
            "latestFirmwareVersion": "4.72.38",
            "isUpdating": False,
            "recordingSettings": {
                "mode": "always",
                "prePaddingSecs": 4,
                "postPaddingSecs": 4,
                "retentionDurationMs": 604800000,
            },
            "privacyMask": {"enabled": False},
            "motionSettings": {"sensitivity": 75},
            "stats": {"rxBytes": 98765432, "txBytes": 1234567},
            "lastMotion": now - 300_000,
        },
    ]


def _seed_ringtones() -> list[UniFiRecord]:
    """Shape from uiprotect's sample bootstrap."""
    return [
        {"id": _oid(), "name": "Default", "size": 208, "isDefault": True, "modelKey": "ringtone"},
        {"id": _oid(), "name": "Bells", "size": 180, "isDefault": False, "modelKey": "ringtone"},
    ]


def _seed_chimes(cameras: list[UniFiRecord], ringtones: list[UniFiRecord]) -> list[UniFiRecord]:
    doorbells = [c["id"] for c in cameras if c.get("isDoorbell")]
    return [
        {
            "id": _oid(),
            "name": "Hallway Chime",
            "type": "UP Chime",
            "modelKey": "chime",
            "mac": "f4:e2:c6:00:00:20",
            "state": "CONNECTED",
            "isConnected": True,
            "cameraIds": doorbells,
            "ringSettings": [
                {
                    "cameraId": camera_id,
                    "ringtoneId": ringtones[0]["id"],
                    "volume": 100,
                    "repeatTimes": 1,
                }
                for camera_id in doorbells
            ],
        }
    ]


def _seed_motion_events(cameras: list[UniFiRecord]) -> list[UniFiRecord]:
    """5 motion events spread across both cameras."""
    cam1 = cameras[0]
    cam2 = cameras[1]
    now = _ts_ms()
    layout = [
        (cam1, now - 60_000),
        (cam2, now - 120_000),
        (cam1, now - 240_000),
        (cam2, now - 480_000),
        (cam1, now - 1_800_000),
    ]
    events: list[UniFiRecord] = []
    for cam, start in layout:
        evt_id = _oid()
        events.append(
            {
                "_id": evt_id,
                "id": evt_id,
                "type": "motion",
                "camera": cam["id"],
                "cameraName": cam["name"],
                "start": start,
                "end": start + 8000,
                "score": 85,
                "thumbnail": _oid(),
                "heatmap": _oid(),
                "metadata": {},
            }
        )
    return events


def _seed_smart_events(cameras: list[UniFiRecord]) -> list[UniFiRecord]:
    """2 smart detections (person) across both cameras."""
    cam1 = cameras[0]
    cam2 = cameras[1]
    now = _ts_ms()
    out: list[UniFiRecord] = []
    for cam, start in [(cam1, now - 30_000), (cam2, now - 600_000)]:
        evt_id = _oid()
        out.append(
            {
                "_id": evt_id,
                "id": evt_id,
                "type": "smartDetectZone",
                "smartDetectTypes": ["person"],
                "camera": cam["id"],
                "cameraName": cam["name"],
                "start": start,
                "end": start + 5000,
                "score": 92,
                "thumbnail": _oid(),
                "metadata": {"detectedAt": start},
            }
        )
    return out


class ProtectStubState:
    """In-memory mock Protect state.

    A fresh instance always starts from seeded data: 2 cameras (one doorbell,
    one outdoor), 1 chime, 5 motion events, and 2 smart-detection events. Per-controller
    isolation matches the Network :class:`StubState` pattern.
    """

    def __init__(self) -> None:
        self.cameras: list[UniFiRecord] = _seed_cameras()
        self.ringtones: list[UniFiRecord] = _seed_ringtones()
        self.chimes: list[UniFiRecord] = _seed_chimes(self.cameras, self.ringtones)
        self.events: list[UniFiRecord] = _seed_motion_events(self.cameras) + _seed_smart_events(
            self.cameras
        )
        # Failure-injection queue: maps method name to FIFO deque of exceptions
        # to raise on subsequent calls. Same shape as StubState._failure_queue.
        self._failure_queue: dict[str, deque[BaseException]] = defaultdict(deque)

    # ----- Failure injection ---------------------------------------------
    def fail_next(self, method_name: str, exception: BaseException) -> None:
        """Queue an exception to be raised on the next call to ``method_name``.

        Mirrors :meth:`StubState.fail_next` so the same composite-rollback test
        pattern applies to Protect composites (e.g. ``provision_camera``).
        """
        self._failure_queue[method_name].append(exception)

    def _check_failure(self, method_name: str) -> None:
        queue = self._failure_queue.get(method_name)
        if queue:
            raise queue.popleft()

    # ----- Cameras --------------------------------------------------------
    # Every read hands back a copy. The real client returns freshly parsed
    # JSON, so a caller that edits a returned record must not be able to edit
    # the stub's state through it. Every id goes through ``path_segment`` first,
    # as it does in :class:`ProtectClient`, so a tool that forwards a malformed
    # id fails here the way it would against a console.
    def _find_camera(self, camera_id: str) -> UniFiRecord | None:
        for cam in self.cameras:
            if cam.get("id") == camera_id or cam.get("_id") == camera_id:
                return cam
        return None

    def list_cameras(self) -> list[UniFiRecord]:
        self._check_failure("list_cameras")
        return copy.deepcopy(self.cameras)

    def get_camera(self, camera_id: str) -> UniFiRecord | None:
        self._check_failure("get_camera")
        path_segment(camera_id, "camera_id")
        cam = self._find_camera(camera_id)
        return copy.deepcopy(cam) if cam is not None else None

    def update_camera(self, camera_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_camera")
        path_segment(camera_id, "camera_id")
        cam = self._find_camera(camera_id)
        if cam is None:
            return None
        _deep_merge(cam, copy.deepcopy(patch))
        return copy.deepcopy(cam)

    # ----- Chimes ---------------------------------------------------------
    def list_chimes(self) -> list[UniFiRecord]:
        self._check_failure("list_chimes")
        return copy.deepcopy(self.chimes)

    def get_chime(self, chime_id: str) -> UniFiRecord | None:
        self._check_failure("get_chime")
        path_segment(chime_id, "chime_id")
        return copy.deepcopy(next((c for c in self.chimes if c["id"] == chime_id), None))

    def update_chime(self, chime_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        self._check_failure("update_chime")
        path_segment(chime_id, "chime_id")
        chime = next((c for c in self.chimes if c["id"] == chime_id), None)
        if chime is None:
            return None
        _deep_merge(chime, copy.deepcopy(patch))
        return copy.deepcopy(chime)

    def list_ringtones(self) -> list[UniFiRecord] | None:
        self._check_failure("list_ringtones")
        return copy.deepcopy(self.ringtones)

    # ----- Events ---------------------------------------------------------
    def list_events(
        self, types: list[str], start_ms: int, end_ms: int, limit: int
    ) -> list[UniFiRecord]:
        self._check_failure("list_events")
        type_set = set(types) if types else None
        out: list[UniFiRecord] = []
        for evt in self.events:
            if type_set is not None and evt.get("type") not in type_set:
                continue
            start = evt.get("start", 0)
            if start < start_ms or start > end_ms:
                continue
            out.append(evt)
        # Most-recent first, then cap to limit.
        out.sort(key=lambda e: e.get("start", 0), reverse=True)
        return copy.deepcopy(out[:limit])

    # ----- Snapshots / thumbnails ----------------------------------------
    def get_snapshot(self, camera_id: str) -> bytes:
        self._check_failure("get_snapshot")
        path_segment(camera_id, "camera_id")
        if self._find_camera(camera_id) is None:
            raise UniFiError(f"Protect GET /cameras/{camera_id}/snapshot returned 404")
        return _TINY_JPEG

    def get_event_thumbnail(self, event_id: str) -> bytes:
        self._check_failure("get_event_thumbnail")
        path_segment(event_id, "event_id")
        if not any(e.get("id") == event_id or e.get("_id") == event_id for e in self.events):
            raise UniFiError(f"Protect GET /events/{event_id}/thumbnail returned 404")
        return _TINY_JPEG

    # ----- Recordings -----------------------------------------------------
    def list_recordings(self, camera_id: str, start_ms: int, end_ms: int) -> list[UniFiRecord]:
        """Three deterministic recordings inside the requested window."""
        self._check_failure("list_recordings")
        path_segment(camera_id, "camera_id")
        if self._find_camera(camera_id) is None:
            raise UniFiError(f"Protect GET /recordings returned 404: camera {camera_id} not found")
        if end_ms <= start_ms:
            return []
        span = end_ms - start_ms
        step = max(span // 4, 1)
        recordings: list[UniFiRecord] = []
        for i in range(3):
            seg_start = start_ms + step * (i + 1) - (step // 2)
            rec_id = _oid()
            recordings.append(
                {
                    "_id": rec_id,
                    "id": rec_id,
                    "camera": camera_id,
                    "start": seg_start,
                    "end": seg_start + min(step, 60_000),
                    "type": "rotating",
                    "size": 1024 * 1024 * (5 + i),
                }
            )
        return recordings


def _deep_merge(dest: dict[str, Any], patch: dict[str, Any]) -> None:
    """Recursively merge ``patch`` into ``dest`` so nested settings update in place.

    Protect uses nested objects for settings (``recordingSettings.mode``,
    ``motionSettings.sensitivity``, ``privacyMask.enabled``). A shallow update
    would clobber peer keys; we recurse into dicts only.
    """
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(dest.get(key), dict):
            _deep_merge(dest[key], value)
        else:
            dest[key] = value


def make_protect_stub_state() -> ProtectStubState:
    """Return a fresh seeded :class:`ProtectStubState`.

    Mirrors :func:`make_stub_state` from the Network stubs: one entrypoint so
    future seeding hooks have a single place to plug in.
    """
    return ProtectStubState()


__all__ = ["ProtectStubState", "make_protect_stub_state"]
