"""Observability tools: site health, WAN, events, alarms, IPS detections, speedtest, top talkers."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from mcp_unifi.annotations import ACTION, READ_ONLY
from mcp_unifi.clients.system_log import client_matcher
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules._params import (
    LookbackHours,
    ResultLimit,
)
from mcp_unifi.modules.network._common import format_json, make_err

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry

logger = logging.getLogger("mcp_unifi.network.observability")

#: Longest look-back the log tools accept, in hours (30 days).
MAX_LOG_HOURS = 720


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_site_health", mutates=False, risk="low")
    async def get_site_health(controller: str = "default") -> str:
        """Report per-subsystem health (wan, lan, wlan, www, vpn).

        Side effects: None (read-only).

        Returns per subsystem ``subsystem``, ``status`` and its metrics.

        Example: get_site_health(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.get_site_health())
        except UniFiError as exc:
            logger.exception("get_site_health failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_wan_status", mutates=False, risk="low")
    async def get_wan_status(controller: str = "default") -> str:
        """Report current WAN status: link, ISP, public IP, throughput, latency.

        Side effects: None (read-only).

        The WAN record from ``get_site_health``; ``{"subsystem": "wan",
        "status": "unknown"}`` when the controller reports none.

        Example: get_wan_status(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.get_wan_status())
        except UniFiError as exc:
            logger.exception("get_wan_status failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_events", mutates=False, risk="low")
    async def list_events(
        limit: ResultLimit = 50, hours: LookbackHours = 24, controller: str = "default"
    ) -> str:
        """List the controller's event log (connections, WAN changes, updates, admin activity).

        Side effects: None (read-only).

        Reads the v2 system log (``system-log/all``), falling back to
        ``/stat/event`` only on older controllers without it. An unreadable log
        is an error naming the path and HTTP status, never an empty list, so an
        empty ``events`` really means nothing was logged.

        Returns ``source``, ``window``, ``window_fully_read`` (false with a
        ``note`` when cut short), ``total``, ``returned``, ``more_available`` and
        ``events`` newest first, each with ``timestamp`` (ms), ``time`` (UTC),
        ``category``, ``key``, ``severity``, ``parameters`` and ``message``.

        Example: list_events(limit=100, hours=48)

        Args:
            limit: Max events to return (default 50, max 1000).
            hours: How far back to read, in hours (default 24, max 720).
            controller: Name of the UniFi controller to target.
        """
        if not 1 <= limit <= 1000:
            return err("limit must be between 1 and 1000")
        if not 1 <= hours <= MAX_LOG_HOURS:
            return err(f"hours must be between 1 and {MAX_LOG_HOURS}")
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_events(limit, hours))
        except UniFiError as exc:
            logger.exception("list_events failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_alarms", mutates=False, risk="low")
    async def list_alarms(
        limit: ResultLimit = 50,
        archived: bool = False,
        hours: LookbackHours = 24,
        controller: str = "default",
    ) -> str:
        """List controller alarms: the critical system log, or archived legacy alarms.

        Side effects: None (read-only).

        Active alarms come from the v2 critical system log
        (``system-log/critical``), falling back to ``/list/alarm`` only where the
        v2 route is absent. ``archived=True`` reads the legacy route alone and
        errors where it is gone. Any failure is an error naming the path and HTTP
        status, never an empty list.

        Returns ``source``, ``window``, ``window_fully_read``, ``total``,
        ``returned``, ``more_available`` and ``alarms`` newest first.

        Example: list_alarms(limit=20, hours=72)

        Args:
            limit: Max alarms to return (default 50, max 1000).
            archived: ``True`` lists archived alarms (legacy controllers only).
            hours: How far back to read the critical log (default 24, max 720).
            controller: Name of the UniFi controller to target.
        """
        if not 1 <= limit <= 1000:
            return err("limit must be between 1 and 1000")
        if not 1 <= hours <= MAX_LOG_HOURS:
            return err(f"hours must be between 1 and {MAX_LOG_HOURS}")
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_alarms(limit, archived, hours))
        except UniFiError as exc:
            logger.exception("list_alarms failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_threat_detections", mutates=False, risk="low")
    async def list_threat_detections(
        hours: LookbackHours = 24,
        client: str = "",
        limit: ResultLimit = 100,
        controller: str = "default",
    ) -> str:
        """List what Threat Management (IDS/IPS) detected or blocked, newest first.

        Side effects: None (read-only).

        Merges IPS matches (``traffic-flows``) with console alerts including
        honeypot hits (``system-log/threat-alert``). Each detection has ``time``,
        ``action`` (``blocked``, ``alerted``, ``unknown``), ``src_ip``,
        ``src_port``, ``dst_ip``, ``dst_port``, ``protocol``, ``signature``,
        ``category``, ``severity``, ``client_name`` and ``source``.

        Both sources failing is an error naming each path and HTTP status. One
        failing, or more rows than one call reads, gives ``warning`` and
        ``complete: false``: a partial list is not proof nothing was blocked.
        IPS settings are ``get_threat_management``'s.

        Example: list_threat_detections(hours=24, client="192.0.2.20")

        Args:
            hours: How far back to read, in hours (default 24, max 720).
            client: Keep detections with this IP or MAC at either end (a
                honeypot hit naming only a MAC matches only a MAC). Empty = all.
            limit: Max detections to return (default 100, max 1000).
            controller: Name of the UniFi controller to target.
        """
        if not 1 <= limit <= 1000:
            return err("limit must be between 1 and 1000")
        if not 1 <= hours <= MAX_LOG_HOURS:
            return err(f"hours must be between 1 and {MAX_LOG_HOURS}")
        if client and client_matcher(client) is None:
            return err(f"client must be an IP address or a MAC address, got {client!r}")
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.list_threat_detections(hours, limit, client))
        except UniFiError as exc:
            logger.exception("list_threat_detections failed")
            return err(str(exc))

    @mcp.tool(annotations=ACTION)
    # Classified mutating even though it changes no configuration: it issues a
    # POST that makes the gateway saturate the WAN for ~30-60s and appends a
    # result row. "Read-only" has to mean the server cannot make the gateway do
    # work on command, not merely that it cannot edit config — an agent that can
    # trigger speed tests in a loop is a denial-of-service on the uplink.
    # ``get_speedtest_results`` (read) still returns previously-run tests.
    @audited("trigger_speedtest", mutates=True, risk="medium")
    async def trigger_speedtest(controller: str = "default") -> str:
        """Kick off a UniFi speed test on the WAN link.

        Side effects: no configuration change, but it uses WAN bandwidth for
        about 30-60 seconds. Read the result with ``get_speedtest_results``.

        Example: trigger_speedtest(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.trigger_speedtest())
        except UniFiError as exc:
            logger.exception("trigger_speedtest failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_speedtest_results", mutates=False, risk="low")
    async def get_speedtest_results(limit: ResultLimit = 10, controller: str = "default") -> str:
        """List recent speed-test results, newest first.

        Side effects: None (read-only).

        Returns per test ``time``, ``xput_up``, ``xput_download``, ``latency``
        and ``server``.

        Example: get_speedtest_results(limit=10)

        Args:
            limit: Max results to return (default 10, max 1000).
            controller: Name of the UniFi controller to target.
        """
        if not 1 <= limit <= 1000:
            return err("limit must be between 1 and 1000")
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.get_speedtest_results(limit))
        except UniFiError as exc:
            logger.exception("get_speedtest_results failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("list_top_talkers", mutates=False, risk="low")
    async def list_top_talkers(limit: ResultLimit = 10, controller: str = "default") -> str:
        """List the connected clients that have moved the most data.

        Side effects: None (read-only).

        Ranks clients connected now by bytes since they connected (not a daily
        total; departed clients are absent). Returns, highest ``total_bytes``
        first, ``mac``, ``hostname``, ``ip``, ``tx_bytes``, ``rx_bytes`` and
        ``total_bytes``.

        Example: list_top_talkers(limit=10)

        Args:
            limit: Max clients to return (default 10, max 1000).
            controller: Name of the UniFi controller to target.
        """
        if not 1 <= limit <= 1000:
            return err("limit must be between 1 and 1000")
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.top_talkers(limit))
        except UniFiError as exc:
            logger.exception("list_top_talkers failed")
            return err(str(exc))
