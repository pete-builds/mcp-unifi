"""Stats & insights tools: system info, gateway/device/client stats, sessions,
anomalies. Wave C — every tool here is READ-ONLY (no writes, no dry_run).

Endpoints were probed read-only against a live UCG-Fiber (UniFi Network
10.4.57, 2026-06-12) before these tools were built. Endpoints with no live
surface on this firmware were deferred rather than shipped as phantom tools:

* IPS/IDS threat events — ``/stat/ips/event`` (404), ``/stat/ips/events`` (404),
  ``/rest/ips`` (400), ``/stat/threat`` (404). No legacy route works, so the
  reader lives in ``observability.list_threat_detections`` instead, on the
  v2 ``traffic-flows`` and ``system-log/threat-alert`` routes (see
  :mod:`mcp_unifi.clients.system_log`).
* DPI app/category traffic — ``/stat/dpi``, ``/stat/sitedpi``, ``/stat/stadpi``
  all return empty (DPI not populated on this gateway) and the reference dicts
  ``/stat/dpiapp`` / ``/stat/dpigroup`` 404. No DPI tools built.
  ``list_top_talkers`` used to read ``/stat/sitedpi`` and so returned nothing
  here; it now ranks the ``/stat/sta`` client list by its byte counters.
* Per-subsystem health — already covered by ``get_site_health`` (it passes the
  full ``/stat/health`` record through), so a separate ``get_network_health``
  is omitted to avoid duplication.

``get_gateway_stats`` and ``get_device_stats`` are device-record readers: both
start from a ``/stat/device`` record and flatten it through
:mod:`mcp_unifi.clients.stats_shape`. That shaping is an allowlist, so it
keeps ``x_authkey`` and ``x_vwirekey`` out today; both tools redact anyway,
because an allowlist that grows later is a leak that ships quietly. See
:mod:`mcp_unifi.redaction`.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

from mcp_unifi.annotations import READ_ONLY
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.dispatcher import resolve_backend
from mcp_unifi.modules._audit import audited
from mcp_unifi.modules._params import (
    LookbackHours,
    ResultLimit,
)
from mcp_unifi.modules.network._common import format_json, make_err
from mcp_unifi.redaction import redact

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry

logger = logging.getLogger("mcp_unifi.network.stats")


def register(mcp: FastMCP, settings: Settings, registry: ControllerRegistry) -> None:
    err = make_err(settings)

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_system_info", mutates=False, risk="low")
    async def get_system_info(controller: str = "default") -> str:
        """Report controller/system info: version, uptime, device type.

        Side effects: None (read-only).

        Returns ``version``, ``build``, ``previous_version``, ``hostname``,
        ``name``, ``uptime`` (s), ``timezone``, ``ubnt_device_type``,
        ``udm_version``, ``console_display_version`` and ``update_available``.

        Example: get_system_info(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.get_system_info())
        except UniFiError as exc:
            logger.exception("get_system_info failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_gateway_stats", mutates=False, risk="low")
    async def get_gateway_stats(controller: str = "default") -> str:
        """Report gateway resource stats: CPU, memory, temperature, throughput.

        Side effects: None (read-only).

        Returns ``cpu_pct``, ``mem_pct``, ``temperatures`` (``{name, type,
        value}`` in C), ``uptime`` (s), ``tx_bytes``/``rx_bytes``, ``num_sta``,
        ``last_wan_ip`` and ``speedtest_status``; ``{}`` with no gateway adopted.

        Example: get_gateway_stats(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(redact(await backend.get_gateway_stats()))
        except UniFiError as exc:
            logger.exception("get_gateway_stats failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_device_stats", mutates=False, risk="low")
    async def get_device_stats(mac: str, controller: str = "default") -> str:
        """Report per-device stats for one UniFi device by MAC.

        Side effects: None (read-only).

        Returns ``name``, ``model``, ``type``, ``state``, ``uptime`` (s),
        ``cpu_pct``, ``mem_pct``, ``satisfaction``, ``num_sta``,
        ``tx_bytes``/``rx_bytes``, and for APs ``tx_retries``/``tx_packets``/
        ``rx_packets``. NOT_FOUND error if no adopted device matches.

        Example: get_device_stats(mac="f4:e2:c6:00:00:02")

        Args:
            mac: MAC address of the device (gateway, AP, or switch).
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            record = await backend.get_device_stats(mac)
            if record is None:
                return err(f"device {mac} not found")
            return format_json(redact(record))
        except UniFiError as exc:
            logger.exception("get_device_stats failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_client_stats", mutates=False, risk="low")
    async def get_client_stats(mac: str, controller: str = "default") -> str:
        """Report per-client traffic, signal, and uptime for one client by MAC.

        Side effects: None (read-only).

        Returns ``hostname``, ``name``, ``ip``, ``is_wired``, ``network``,
        ``essid``, ``uptime``, ``first_seen``/``last_seen``, wireless
        ``signal``/``rssi``/``satisfaction``, ``tx_rate``/``rx_rate``,
        ``tx_bytes``/``rx_bytes``, ``tx_retries``, ``anomalies`` and wired
        ``wired_*`` fields. NOT_FOUND error if the client is not connected.

        Example: get_client_stats(mac="aa:bb:cc:00:00:01")

        Args:
            mac: MAC address of the connected client.
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            record = await backend.get_client_stats(mac)
            if record is None:
                return err(f"client {mac} not found or not currently connected")
            return format_json(record)
        except UniFiError as exc:
            logger.exception("get_client_stats failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_client_sessions", mutates=False, risk="low")
    async def get_client_sessions(
        mac: str = "",
        hours: LookbackHours = 24,
        limit: ResultLimit = 50,
        controller: str = "default",
    ) -> str:
        """List recent client connection sessions over a time window.

        Side effects: None (read-only).

        Returns per association, newest first, ``mac``, ``hostname``, ``name``,
        ``ip``, ``assoc_time`` (epoch s), ``duration`` (s), ``rx_bytes``/
        ``tx_bytes``, ``is_wired``, ``is_guest``, ``ap_mac`` and
        ``satisfaction``.

        Example: get_client_sessions(mac="aa:bb:cc:00:00:01", hours=48, limit=20)

        Args:
            mac: One client's MAC. Empty (default) returns every client.
            hours: Look-back window in hours (default 24, max 720).
            limit: Max sessions to return (default 50, max 1000).
            controller: Name of the UniFi controller to target.
        """
        if not 1 <= hours <= 720:
            return err("hours must be between 1 and 720")
        if not 1 <= limit <= 1000:
            return err("limit must be between 1 and 1000")
        end = int(time.time())
        start = end - hours * 3600
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.get_client_sessions(mac, start, end, limit))
        except UniFiError as exc:
            logger.exception("get_client_sessions failed")
            return err(str(exc))

    @mcp.tool(annotations=READ_ONLY)
    @audited("get_anomalies", mutates=False, risk="low")
    async def get_anomalies(controller: str = "default") -> str:
        """List client-impacting anomalies the controller has detected.

        Side effects: None (read-only).

        Returns per anomaly ``anomaly`` (e.g. ``USER_HIGH_TCP_LATENCY``), ``mac``
        (the client) and ``timestamps`` (epoch ms).

        Example: get_anomalies(controller="default")

        Args:
            controller: Name of the UniFi controller to target.
        """
        try:
            backend = resolve_backend(registry, controller)
            return format_json(await backend.get_anomalies())
        except UniFiError as exc:
            logger.exception("get_anomalies failed")
            return err(str(exc))
