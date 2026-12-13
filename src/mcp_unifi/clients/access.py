"""Async UniFi Access client.

Talks to the UniFi Access service (door controllers, NFC readers, credentials,
visitor passes, badge-scan events). Uses the local Access API key on port
``12445`` via the ``X-API-Key`` header, mirroring the Network and Protect
clients. Base path is ``/proxy/access/api/v2``.

The v0.10 surface is read-only by design: the Access API key only authorises
GETs; door unlocks, credential issuance, and visitor-pass creation require a
separate session-token flow that v0.10 does not implement (see the spec doc
``docs/v0.10-access-module.md``, Option B is the deferred write path).

Like :class:`ProtectClient`, responses are NOT wrapped in a ``{"meta":...,
"data":...}`` envelope, though an enveloped body is unwrapped if a hub sends
one. Each method returns either a list of records or a single record.
Retries one ``ConnectError`` and surfaces transport faults as
:class:`UniFiError` so all three module clients share one exception class.
"""

from __future__ import annotations

import logging
import ssl
from typing import Any

import httpx

from mcp_unifi.clients.errors import describe_error_body, parse_json_body
from mcp_unifi.clients.ids import path_segment
from mcp_unifi.clients.retry import request_with_retry
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.models import UniFiRecord

logger = logging.getLogger("mcp_unifi.access_client")


#: Most pages :meth:`AccessClient._get_list` follows before refusing the list.
_MAX_PAGES = 50

#: Keys a ``{"code", "msg", "data"}`` style envelope can carry beside ``data``.
_ENVELOPE_KEYS = frozenset({"code", "msg", "message", "data", "pagination"})


def _unwrap_envelope(result: Any) -> Any:
    """Return the payload of an enveloped Access body, or ``result`` unchanged.

    Access is documented as returning bare records, but a hub that wraps its
    answers as ``{"code": "SUCCESS", "data": [...]}`` would otherwise read as
    "no records": a dict is not a list, and the envelope is not the record. A
    body with a list under ``data`` is always unwrapped. A body with a record
    under ``data`` is unwrapped only when every other key is an envelope key,
    so a real record that happens to have a ``data`` field is left alone.
    """
    if not isinstance(result, dict) or "data" not in result:
        return result
    data = result["data"]
    if isinstance(data, list) or (isinstance(data, dict) and set(result) <= _ENVELOPE_KEYS):
        return data
    return result


class AccessClient:
    """Thin async wrapper around the UniFi Access REST API.

    Args:
        host: Access hub / gateway IP or hostname (no scheme).
        api_key: Local Access API key. Sent as ``X-API-Key`` on every request.
        port: HTTPS port. Defaults to 12445 (the direct Access app port).
        verify_ssl: Verify the controller's TLS cert. Access hubs ship with a
            self-signed cert; defaults to ``False`` to match Network/Protect.
        timeout: Per-request timeout in seconds. Reads are fast so 15s is
            plenty; longer timeouts only matter for the write path that
            v0.10 does not expose.
    """

    def __init__(
        self,
        host: str,
        api_key: str,
        port: int = 12445,
        verify_ssl: bool | ssl.SSLContext = False,
        timeout: float = 15.0,
    ) -> None:
        self.host = host
        self.port = port
        self._base = f"https://{host}:{port}/proxy/access/api/v2"
        self._client = httpx.AsyncClient(
            timeout=timeout,
            verify=verify_ssl,
            headers={
                "X-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    async def _request(
        self,
        method: str,
        path: str,
        json: dict[str, Any] | None = None,
    ) -> Any:
        """Issue a JSON-returning request with one retry on ConnectError.

        Errors and transport faults surface as :class:`UniFiError` so callers
        share one exception class with the Network and Protect clients.
        """
        url = f"{self._base}{path}"
        resp = await request_with_retry(
            self._client,
            method,
            url,
            logger=logger,
            service="Access",
            error_cls=UniFiError,
            json=json,
        )
        if resp.status_code >= 400:
            raise UniFiError(
                f"Access {method} {path} returned {resp.status_code}"
                f"{describe_error_body(resp, json)}"
            )
        if not resp.content:
            return None
        body = parse_json_body(resp, f"Access {method} {path}")
        # Only a status envelope's code: a record can carry a ``code`` field of its own.
        is_envelope = isinstance(body, dict) and set(body) <= _ENVELOPE_KEYS
        code = body.get("code") if is_envelope else None
        if isinstance(code, str) and code != "SUCCESS":
            # The hub refused with a 200. Read as data, the ``data: null``
            # beside it became "no credentials", and an audit came back clean.
            msg = body.get("msg") or body.get("message")
            raise UniFiError(
                f"Access {method} {path} returned {resp.status_code} with code {code}"
                + (f": {msg}" if isinstance(msg, str) and msg else "")
            )
        return body

    @staticmethod
    def _ensure_record(result: Any) -> UniFiRecord:
        result = _unwrap_envelope(result)
        if isinstance(result, list) and result:
            first = result[0]
            return first if isinstance(first, dict) else {}
        if isinstance(result, dict):
            return result
        return {}

    @staticmethod
    def _ensure_list(result: Any, label: str = "") -> list[UniFiRecord]:
        """A list read's records. No body is an empty list; any other shape raises."""
        if result is None:
            return []
        # ``{"code": "SUCCESS", "data": null}``: an empty list sent as null.
        envelope = isinstance(result, dict) and set(result) <= _ENVELOPE_KEYS
        if envelope and result.get("data") is None:
            return []
        result = _unwrap_envelope(result)
        if isinstance(result, list):
            return [item for item in result if isinstance(item, dict)]
        raise UniFiError(
            f"Access GET {label} returned {type(result).__name__} where a list was expected"
        )

    async def _get_list(self, path: str, *, cap: int | None = None) -> list[UniFiRecord]:
        """Every record of a list read, following ``pagination`` when the hub pages.

        A body whose ``pagination.total`` is more than it carried is a first
        page. The rest are asked for with ``page_num`` and ``page_size``, the
        names the hub echoes back; not verified on a hub that pages. A hub that
        answers a later page with the same records, or stops short of
        ``total``, raises instead of handing back part of the list as if it
        were all of it. ``cap`` stops early once that many records are in hand.
        """
        records = await self._read_pages(path, cap)
        return records if cap is None else records[:cap]

    async def _read_pages(self, path: str, cap: int | None) -> list[UniFiRecord]:
        body = await self._request("GET", path)
        records = self._ensure_list(body, path)
        pagination = body.get("pagination") if isinstance(body, dict) else None
        if not isinstance(pagination, dict):
            return records
        total = pagination.get("total")
        if not isinstance(total, int) or len(records) >= total:
            return records
        size = pagination.get("page_size")
        size = size if isinstance(size, int) and size > 0 else max(len(records), 1)
        page = pagination.get("page_num")
        page = page if isinstance(page, int) else 1
        last = records
        sep = "&" if "?" in path else "?"
        # A capped read (events) may need more pages than the default budget.
        pages = _MAX_PAGES if cap is None else max(_MAX_PAGES, -(-cap // size) + 1)
        for _ in range(pages):
            if (cap is not None and len(records) >= cap) or len(records) >= total:
                return records
            page += 1
            batch = self._ensure_list(
                await self._request("GET", f"{path}{sep}page_num={page}&page_size={size}"), path
            )
            if not batch:
                break
            if batch == last:
                raise UniFiError(
                    f"Access GET {path} answered page {page} with the records of the page "
                    f"before; it reports {total} records, so the list cannot be read whole"
                )
            records.extend(batch)
            last = batch
        if (cap is not None and len(records) >= cap) or len(records) >= total:
            return records
        raise UniFiError(
            f"Access GET {path} reports {total} records but {len(records)} came back; "
            "refusing to report part of the list as all of it"
        )

    # ------------------------------------------------------------------
    # Doors
    # ------------------------------------------------------------------

    async def list_doors(self) -> list[UniFiRecord]:
        return await self._get_list("/doors")

    async def get_door(self, door_id: str) -> UniFiRecord:
        return self._ensure_record(
            await self._request("GET", f"/doors/{path_segment(door_id, 'door_id')}")
        )

    async def list_door_groups(self) -> list[UniFiRecord]:
        return await self._get_list("/door_groups")

    # ------------------------------------------------------------------
    # Access policies
    # ------------------------------------------------------------------

    async def list_access_policies(self) -> list[UniFiRecord]:
        return await self._get_list("/access_policies")

    async def get_access_policy(self, policy_id: str) -> UniFiRecord:
        return self._ensure_record(
            await self._request("GET", f"/access_policies/{path_segment(policy_id, 'policy_id')}")
        )

    # ------------------------------------------------------------------
    # Credentials
    # ------------------------------------------------------------------

    async def list_credentials(self) -> list[UniFiRecord]:
        return await self._get_list("/credentials")

    async def get_credential(self, credential_id: str) -> UniFiRecord:
        return self._ensure_record(
            await self._request(
                "GET", f"/credentials/{path_segment(credential_id, 'credential_id')}"
            )
        )

    # ------------------------------------------------------------------
    # Visitors
    # ------------------------------------------------------------------

    async def list_visitors(self) -> list[UniFiRecord]:
        return await self._get_list("/visitors")

    async def get_visitor(self, visitor_id: str) -> UniFiRecord:
        return self._ensure_record(
            await self._request("GET", f"/visitors/{path_segment(visitor_id, 'visitor_id')}")
        )

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    async def list_events(
        self,
        start_ms: int,
        end_ms: int,
        limit: int,
        result: str = "",
        door_id: str = "",
    ) -> list[UniFiRecord]:
        """List badge-scan / door events with optional filters.

        ``result`` filters by outcome (``"granted"``, ``"denied"``); empty
        returns both. ``door_id`` narrows to one door; empty returns events
        across every door. ``start_ms`` / ``end_ms`` are epoch milliseconds.
        """
        parts = [f"start={start_ms}", f"end={end_ms}", f"limit={limit}"]
        if result:
            parts.append(f"result={path_segment(result, 'result')}")
        if door_id:
            parts.append(f"door_id={path_segment(door_id, 'door_id')}")
        query = "&".join(parts)
        return await self._get_list(f"/events?{query}", cap=limit)

    # ------------------------------------------------------------------
    # Devices
    # ------------------------------------------------------------------

    async def list_devices(self) -> list[UniFiRecord]:
        return await self._get_list("/devices")

    async def get_device(self, device_id: str) -> UniFiRecord:
        return self._ensure_record(
            await self._request("GET", f"/devices/{path_segment(device_id, 'device_id')}")
        )

    # ------------------------------------------------------------------
    # System
    # ------------------------------------------------------------------

    async def get_system_info(self) -> UniFiRecord:
        return self._ensure_record(await self._request("GET", "/system/info"))

    async def list_users(self) -> list[UniFiRecord]:
        return await self._get_list("/users")


__all__ = ["AccessClient"]
