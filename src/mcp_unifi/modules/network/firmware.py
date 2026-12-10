"""Rolling firmware update: one approval, then every AP and switch in turn.

WHY THIS IS A JOB, NOT ONE LONG CALL
------------------------------------
Updating an access point can drop the Wi-Fi the MCP client is on, and
updating a switch can cut the link to the host this server runs on. A single
``tools/call`` that waited for every device would lose its answer the first
time either happened (the 2026-07-28 transport has no stream resumption). So
``start_firmware_update`` asks once, starts a background job inside this
server process, and returns at once; ``get_firmware_update_status`` reads the
job. The job only needs this server to reach the controller, and it keeps
polling through short outages until a per-device deadline.

WHAT IT COVERS
--------------
Adopted access points (``uap``) and switches (``usw``) whose record says
``upgradable``, access points first, then switches, each group by name. One
device at a time: the next starts only after the last is back online
(``state == 1``) on a new version. The first device that fails or misses its
deadline stops the job; the rest are left alone.

Gateways are listed but never touched: on a UniFi OS console the gateway's
firmware is the console's own, and that update is not driven from here.
Cameras are not Network devices at all; ``list_camera_firmware`` (Protect)
reports them.

APPROVAL
--------
The tool is a preview tool (``PREVIEW_TOOLS``): the body queues the plan and
writes nothing. In token mode (``MCP_UNIFI_APPROVAL=token``, the default) the
call returns the plan with a token, and one ``confirm_destructive_action``
starts the whole run. In elicit mode (``MCP_UNIFI_APPROVAL=elicit``, opt-in)
the person is shown the plan in one prompt and the run starts on their yes.

What is approved is the DEVICE LIST, updated to whatever firmware the
controller offers, as UniFi's own "update all" does. The controller's upgrade
command names no version, so "exactly this version" cannot be guaranteed: an
earlier design tried, and each check it added opened a new edge case (four
review rounds, PR #296). The versions in the plan are what the controller
offered when it was built. Before starting, the executor checks once that every
planned device is still there and still has an update, and refuses otherwise;
a device that became upgradable later is not added. Each device's final
version is reported, flagged when it differs from what was offered.

A job lives in this process only. A server restart loses the job record (not
the devices already updating, which finish on their own); the status tool then
says no job is known.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from mcp_unifi.annotations import DESTRUCTIVE, READ_ONLY
from mcp_unifi.clients.errors import outcome_unknown
from mcp_unifi.clients.mac import same_mac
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

logger = logging.getLogger("mcp_unifi.network.firmware")

#: Device types the rolling update installs, in the order they run.
UPDATE_ORDER: tuple[str, ...] = ("uap", "usw")

#: Gateway device types. Listed in the plan, never updated by the job.
GATEWAY_TYPES: frozenset[str] = frozenset({"ugw", "udm", "uxg"})

#: UniFi device ``state`` for "connected".
STATE_CONNECTED = 1

#: Seconds between status reads while a device updates.
POLL_SECONDS: float = 15.0

#: How long one device may take to come back on its new version.
DEVICE_TIMEOUT_SECONDS: float = 20 * 60

#: How long a device may take to be online and readable before its turn
#: (the devices behind a switch that just rebooted are still reconnecting).
READY_TIMEOUT_SECONDS: float = 5 * 60

#: Finished jobs kept for the status tool (the running one is always kept).
_MAX_JOBS_KEPT = 10


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class _Step:
    mac: str
    name: str
    type: str
    from_version: str
    to_version: str
    status: str = "waiting"  # waiting | updating | done | failed | not_started
    detail: str = ""
    final_version: str = ""
    started_at: str | None = None
    finished_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "mac": self.mac,
            "name": self.name,
            "type": self.type,
            "from_version": self.from_version,
            "to_version": self.to_version,
            "final_version": self.final_version,
            "status": self.status,
            "detail": self.detail,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


@dataclass
class FirmwareJob:
    """One rolling update run. Kept in memory for the status tool."""

    job_id: str
    controller: str
    steps: list[_Step]
    status: str = "running"  # running | succeeded | failed
    started_at: str = field(default_factory=_now_iso)
    finished_at: str | None = None
    stopped_because: str = ""
    task: asyncio.Task[None] | None = field(default=None, repr=False)

    def summary(self) -> str:
        done = sum(1 for s in self.steps if s.status == "done")
        total = len(self.steps)
        if self.status == "running":
            current = next((s for s in self.steps if s.status == "updating"), None)
            where = f", now updating {current.name}" if current else ""
            return f"Running: {done} of {total} devices updated{where}."
        if self.status == "succeeded":
            differs = [
                f"{s.name} on {s.final_version} ({s.to_version} was offered)"
                for s in self.steps
                if s.final_version and s.final_version != s.to_version
            ]
            note = f" Not the version offered at approval: {'; '.join(differs)}." if differs else ""
            return f"Finished: all {total} devices updated.{note}"
        failed = next((s for s in self.steps if s.status == "failed"), None)
        at = f" at {failed.name}: {failed.detail}" if failed else f": {self.stopped_because}"
        return f"Stopped after {done} of {total} devices{at}. The rest were not touched."

    def as_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "controller": self.controller,
            "status": self.status,
            "summary": self.summary(),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "stopped_because": self.stopped_because,
            "steps": [s.as_dict() for s in self.steps],
        }


_JOBS: dict[str, FirmwareJob] = {}


def reset_firmware_jobs() -> None:
    """Forget every job (test isolation). Running tasks are cancelled."""
    for job in _JOBS.values():
        if job.task is not None and not job.task.done():
            job.task.cancel()
    _JOBS.clear()


def running_job() -> FirmwareJob | None:
    return next((j for j in _JOBS.values() if j.status == "running"), None)


def latest_job() -> FirmwareJob | None:
    return next(reversed(_JOBS.values()), None)


def _remember(job: FirmwareJob) -> None:
    _JOBS[job.job_id] = job
    finished = [k for k, j in _JOBS.items() if j.status != "running"]
    for key in finished[: max(0, len(finished) - _MAX_JOBS_KEPT)]:
        _JOBS.pop(key, None)


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def build_plan(devices: list[UniFiRecord]) -> dict[str, Any]:
    """Split the device list into the ordered update plan and what it skips.

    Returns ``{"steps": [...], "not_included": [...]}``. A step is an adopted
    AP or switch with ``upgradable`` set; ``not_included`` names every other
    device that offers an update, with the reason it is left out.
    """
    steps: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    for dev in devices:
        if not isinstance(dev, dict) or not dev.get("upgradable"):
            continue
        entry = {
            "mac": _text(dev.get("mac")),
            "name": _text(dev.get("name")) or _text(dev.get("mac")),
            "type": _text(dev.get("type")),
            "from_version": _text(dev.get("version")),
            "to_version": _text(dev.get("upgrade_to_firmware")),
        }
        if not entry["mac"]:
            continue
        if dev.get("adopted") is False:
            skipped.append({**entry, "reason": "not adopted"})
        elif entry["type"] in GATEWAY_TYPES:
            skipped.append({**entry, "reason": "gateway: update it from the UniFi app"})
        elif entry["type"] not in UPDATE_ORDER:
            skipped.append({**entry, "reason": "device type not covered by the rolling update"})
        elif not entry["to_version"]:
            skipped.append({**entry, "reason": "controller names no target version"})
        elif entry["to_version"] == entry["from_version"]:
            skipped.append({**entry, "reason": "already on the offered version"})
        else:
            steps.append(entry)
    steps.sort(key=lambda s: (UPDATE_ORDER.index(s["type"]), s["name"].lower(), s["mac"]))
    return {"steps": steps, "not_included": skipped}


_DOTTED = re.compile(r"^\d+(?:\.\d+)*$")


def _older(new: str, old: str) -> bool:
    """``True`` only when both are dotted numbers and ``new`` sorts below ``old``.

    UniFi device firmware is dotted numbers (``8.0.1.17079``). Anything else
    cannot be ordered, and is judged by "it changed" alone.
    """
    if not (_DOTTED.match(new) and _DOTTED.match(old)):
        return False
    a = [int(p) for p in new.split(".")]
    b = [int(p) for p in old.split(".")]
    width = max(len(a), len(b))
    return a + [0] * (width - len(a)) < b + [0] * (width - len(b))


def _plan_drift(planned: list[dict[str, str]], devices: list[UniFiRecord]) -> list[str]:
    """Reasons the approved plan no longer matches the controller, if any."""
    problems: list[str] = []
    for step in planned:
        dev = next((d for d in devices if same_mac(d.get("mac"), step["mac"])), None)
        if dev is None:
            problems.append(f"{step['name']} is no longer adopted")
        elif not dev.get("upgradable"):
            problems.append(f"{step['name']} no longer offers an update")
    return problems


async def _wait_until_updated(backend: Backend, step: _Step, baseline: str) -> str | None:
    """Poll until the device is connected on a new version. ``None`` = done.

    ``baseline`` is the version read just before the command. Done means
    connected (``state == 1``) on any other non-empty version; that version is
    recorded on the step. Read errors count as "not back yet": a switch update
    can cut this server off from the controller for a minute or two. Only the
    deadline fails it.
    """
    deadline = time.monotonic() + DEVICE_TIMEOUT_SECONDS
    last_seen = "no answer from the controller yet"
    while True:
        # Never sleep past the deadline: the last read lands on it, not after.
        await asyncio.sleep(min(POLL_SECONDS, max(0.0, deadline - time.monotonic())))
        try:
            dev = await backend.get_device_by_mac(step.mac)
        except Exception as exc:  # any transport failure during the outage
            last_seen = f"controller unreachable ({type(exc).__name__})"
            dev = None
        else:
            if dev is None:
                last_seen = "device missing from the controller's list"
            else:
                version = _text(dev.get("version"))
                state = dev.get("state")
                if state == STATE_CONNECTED and version and version != baseline:
                    if _older(version, baseline):
                        # A failed flash can boot a backup image: a different
                        # version is not proof of an update when it is older.
                        return (
                            f"came back on {version}, older than the {baseline} it "
                            "had before the update (a possible rollback)"
                        )
                    step.final_version = version
                    return None
                last_seen = f"state {state}, version {version or 'unknown'}"
        if time.monotonic() >= deadline:
            minutes = round(DEVICE_TIMEOUT_SECONDS / 60)
            return (
                f"did not come back on a new version within {minutes} minutes "
                f"(last seen: {last_seen})"
            )


async def _ready_check(backend: Backend, step: _Step) -> tuple[str, str]:
    """Wait (bounded) for one device to be readable and online before its turn.

    Returns ``("go", <version read now>)``, ``("already", detail)`` when it no
    longer has an update (it updated itself meanwhile), or ``("stop", reason)``
    when it never came online or left the controller. The devices behind a
    switch that just rebooted are still reconnecting, so one failed read is
    not a reason to stop the run.
    """
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    while True:
        try:
            dev = await backend.get_device_by_mac(step.mac)
        except Exception as exc:  # unreadable: keep waiting until the deadline
            waiting = f"could not read it ({type(exc).__name__})"
        else:
            if dev is None:
                return "stop", "the device is no longer on the controller"
            if dev.get("state") == STATE_CONNECTED and _text(dev.get("version")):
                break
            if dev.get("state") == STATE_CONNECTED:
                # Without a version there is no baseline to tell "updated"
                # from "not yet" afterwards, so nothing is sent until there is.
                waiting = "it reported no firmware version"
            else:
                waiting = f"it was not online (state {dev.get('state')})"
        if time.monotonic() >= deadline:
            minutes = round(READY_TIMEOUT_SECONDS / 60)
            return "stop", f"nothing was sent: after {minutes} minutes {waiting}"
        await asyncio.sleep(min(POLL_SECONDS, max(0.0, deadline - time.monotonic())))
    version = _text(dev.get("version"))
    if not dev.get("upgradable"):
        if version != step.from_version and not _older(version, step.from_version):
            step.final_version = version
            return "already", f"no update needed any more (now on {version})"
        return "stop", (
            f"the controller no longer offers it an update and it is still on {version}; "
            "nothing was sent"
        )
    return "go", version


def _stop(job: FirmwareJob, index: int, reason: str) -> None:
    step = job.steps[index]
    step.status, step.detail, step.finished_at = "failed", reason, _now_iso()
    for later in job.steps[index + 1 :]:
        later.status = "not_started"
    job.status = "failed"
    logger.warning("firmware update: stopped", extra={"job_id": job.job_id, "mac": step.mac})


def _close_open_steps(job: FirmwareJob, detail: str) -> None:
    """Never leave a step reading "updating" or "waiting" on a finished job."""
    for step in job.steps:
        if step.status == "updating":
            step.status, step.detail, step.finished_at = "failed", detail, _now_iso()
        elif step.status == "waiting":
            step.status = "not_started"


async def _run_job(job: FirmwareJob, backend: Backend) -> None:
    try:
        for index, step in enumerate(job.steps):
            step.status = "updating"
            step.started_at = _now_iso()
            verdict, reason = await _ready_check(backend, step)
            if verdict == "stop":
                _stop(job, index, reason)
                return
            if verdict == "already":
                step.status, step.detail, step.finished_at = "done", reason, _now_iso()
                continue
            logger.info(
                "firmware update: starting device",
                extra={"job_id": job.job_id, "mac": step.mac, "to": step.to_version},
            )
            unknown = False
            try:
                accepted = await backend.upgrade_device(step.mac)
            except UniFiError as exc:
                if outcome_unknown(exc):
                    # The command may have reached the controller. Never send
                    # it again; watch the device, which settles it either way.
                    logger.warning(
                        "firmware update: command outcome unknown, watching the device",
                        extra={"job_id": job.job_id, "mac": step.mac},
                    )
                    accepted, unknown = True, True
                else:
                    accepted, step.detail = False, f"the upgrade command failed: {exc}"
            except Exception as exc:  # a transport error the client did not wrap
                accepted = False
                step.detail = f"the upgrade command failed ({type(exc).__name__})"
            else:
                if not accepted:
                    step.detail = "the controller does not know this device"
            baseline = reason  # the version read just before the command
            problem = (
                (await _wait_until_updated(backend, step, baseline)) if accepted else step.detail
            )
            if problem is not None:
                if unknown:
                    problem = (
                        "the upgrade command's outcome was unknown (it timed out after it "
                        f"was sent) and the device was then watched: {problem}"
                    )
                _stop(job, index, problem)
                return
            step.status, step.detail = "done", f"online on {step.final_version}"
            if step.final_version != step.to_version:
                step.detail += f" ({step.to_version} was offered when approved)"
            step.finished_at = _now_iso()
        job.status = "succeeded"
    except asyncio.CancelledError:
        job.status = "failed"
        job.stopped_because = "the job was cancelled (server shutting down)"
        _close_open_steps(job, "interrupted; the device may still be installing")
        raise
    except Exception as exc:  # never leave a job stuck in "running"
        logger.exception("firmware update job crashed", extra={"job_id": job.job_id})
        job.status = "failed"
        job.stopped_because = f"unexpected error: {type(exc).__name__}"
        _close_open_steps(job, f"stopped by an unexpected error ({type(exc).__name__})")
    finally:
        job.finished_at = _now_iso()


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    """Register the rolling firmware update tools on ``mcp``."""
    err = make_err(settings)

    @mcp.tool(annotations=DESTRUCTIVE)
    @audited("start_firmware_update", mutates=True, risk="critical")
    async def start_firmware_update(controller: str = "default", dry_run: bool = False) -> str:
        """Update every AP and switch with firmware waiting, one at a time, on one approval.

        Builds a plan from the controller's device list: each adopted access
        point and switch whose record says ``upgradable``, access points
        first, then switches, by name. Gateways and devices of other types
        are listed under ``not_included`` with the reason (a gateway is
        updated from the UniFi app). Cameras are not covered: see
        ``list_camera_firmware``.

        Side effects:
        - Each device reboots onto its new firmware: an access point drops its
          Wi-Fi clients for a few minutes, a switch drops everything plugged
          into it.
        - One device at a time. The next starts only after the last is back
          online on a new, not older, version. The first failure, a device not
          back within 20 minutes, or one back on an older version (a possible
          rollback) stops the job and leaves the rest untouched.
        - The approval covers the device list, once: each device is updated
          to whatever firmware the controller offers when its turn comes (the
          controller's upgrade command names no version). The versions in the
          plan are what it offers now. Before starting, the plan is checked
          once: if a planned device is gone or no longer has an update,
          nothing starts. A device that gains an update later is not added.
          Each device's ``final_version`` is reported, flagged when it is not
          the version offered at approval.
        - The update runs in the background on this server. Over HTTP it
          survives the caller losing its connection; over stdio, closing the
          client ends the server and the job with it (devices already
          updating finish on their own). This call returns as soon as the job
          starts: ``{"started": true, "job_id", "plan", "check_with"}``. Read
          progress and the final summary with ``get_firmware_update_status``.
        - ``dry_run=True`` returns ``{"dry_run": true, "plan", "not_included",
          "summary"}`` and changes nothing. With nothing to update, the answer
          is ``{"nothing_to_update": true, "not_included"}`` and nothing is
          asked. Otherwise, by default (``MCP_UNIFI_APPROVAL=token``) this
          returns the plan with a token, and one ``confirm_destructive_action``
          call with it starts the whole run; with ``MCP_UNIFI_APPROVAL=elicit``
          (opt-in) the person is shown the plan in a single prompt instead.
        - Only one update job runs at a time on this server.

        Example: start_firmware_update(dry_run=True)

        Args:
            controller: Name of the UniFi controller to target.
            dry_run: Return the plan without asking or updating anything.
        """
        try:
            backend = resolve_backend(registry, controller)
            site = registry.resolve_name(controller)
        except UniFiError as exc:
            return err(str(exc))
        current = running_job()
        if current is not None:
            mine = f" (job {current.job_id})" if current.controller == site else ""
            return err(
                f"A firmware update is already running on this server{mine}. "
                "Check it with get_firmware_update_status."
            )
        try:
            devices = await backend.list_devices()
        except UniFiError as exc:
            logger.exception("start_firmware_update read failed")
            return err(str(exc))
        plan = build_plan(devices)
        steps: list[dict[str, str]] = plan["steps"]
        not_included: list[dict[str, str]] = plan["not_included"]
        names = ", ".join(
            f"{s['name']} (on {s['from_version']}, offered {s['to_version']})" for s in steps
        )
        order = f"{len(steps)} device(s) in this order: {names}"
        summary = (
            "Approving this approves the DEVICES, not exact versions: each one gets "
            "whatever firmware the controller offers when its turn comes, which can "
            "differ from the version shown in the plan; each device's final version is "
            f"reported. Update the {len(steps)} device(s) in the plan, in its order. "
            "Each device reboots onto its new firmware: an "
            "access point drops its Wi-Fi clients and a switch drops everything "
            "plugged into it, for a few minutes each, one device at a time"
        )
        if not steps:
            return format_json(
                {
                    "nothing_to_update": True,
                    "controller": controller,
                    "not_included": not_included,
                    "summary": "No access point or switch has firmware waiting.",
                }
            )
        if dry_run:
            return format_json(
                {
                    "dry_run": True,
                    "controller": controller,
                    "plan": steps,
                    "not_included": not_included,
                    "summary": f"Would update {order}",
                }
            )

        async def _execute() -> str:
            if running_job() is not None:
                return err("A firmware update is already running on this server.")
            try:
                fresh = await backend.list_devices()
            except UniFiError as exc:
                logger.exception("start_firmware_update confirm re-read failed")
                return err(str(exc))
            drift = _plan_drift(steps, fresh)
            if drift:
                return err(
                    "The update plan changed since it was approved, so nothing was "
                    "started: " + "; ".join(drift) + ". Preview it again."
                )
            # Checked again after the await above, with no await from here to
            # _remember: two confirmations racing must not start two jobs.
            if running_job() is not None:
                return err("A firmware update is already running on this server.")
            job = FirmwareJob(
                job_id=str(uuid.uuid4()),
                controller=site,
                steps=[_Step(**s) for s in steps],
            )
            _remember(job)
            job.task = asyncio.create_task(_run_job(job, backend))
            return format_json(
                {
                    "started": True,
                    "job_id": job.job_id,
                    "controller": controller,
                    "plan": steps,
                    "not_included": not_included,
                    "check_with": "get_firmware_update_status",
                }
            )

        pending = get_pending_actions().put(
            action="start_firmware_update",
            controller=controller,
            resource={"plan": steps, "not_included": not_included, "summary": summary},
            executor=_execute,
        )
        return format_preview_envelope(pending)

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_firmware_update_status", mutates=False, risk="low")
    async def get_firmware_update_status(job_id: str = "", controller: str = "default") -> str:
        """Show the progress or final result of a rolling firmware update.

        Side effects: None (read-only). Reads this server's memory, not the
        controller.

        Returns ``{"job_id", "controller", "status", "summary", "started_at",
        "finished_at", "stopped_because", "steps"}``. ``status`` is ``running``,
        ``succeeded`` or ``failed``; ``summary`` is one plain sentence; each
        step names the device, its ``from_version``, the ``to_version`` offered
        at approval, the ``final_version`` it ended on, and its own status
        (``waiting``, ``updating``, ``done``, ``failed``, ``not_started``).
        With no job known (none started, or the server restarted since) the
        answer is ``{"job": null, "summary"}``.

        Only jobs started on ``controller`` are shown.

        Example: get_firmware_update_status()

        Args:
            job_id: The ``job_id`` from ``start_firmware_update``. Empty
                (default) means the most recent job on this controller.
            controller: Name of the UniFi controller the job ran on.
        """
        try:
            resolve_backend(registry, controller)
            site = registry.resolve_name(controller)
        except UniFiError as exc:
            return err(str(exc))
        jobs = [j for j in _JOBS.values() if j.controller == site]
        if job_id:
            job = next((j for j in jobs if j.job_id == job_id), None)
        else:
            job = jobs[-1] if jobs else None
        if job is None:
            if job_id:
                return err(f"No firmware update job {job_id} is known to this server.")
            return format_json(
                {
                    "job": None,
                    "summary": "No firmware update has run since this server started.",
                }
            )
        return format_json(job.as_dict())


__all__ = [
    "DEVICE_TIMEOUT_SECONDS",
    "POLL_SECONDS",
    "FirmwareJob",
    "build_plan",
    "latest_job",
    "register",
    "reset_firmware_jobs",
    "running_job",
]
