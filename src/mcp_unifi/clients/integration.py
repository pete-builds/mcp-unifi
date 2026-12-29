"""Route network and WLAN writes through the official Integration API (ADR 0008).

The tools above this layer keep speaking the private API's shape: private
``_id`` values in, private ``networkconf``/``wlanconf`` records out. This
class sits behind :class:`~mcp_unifi.backends.RealBackend` and, per write,
either sends it through ``/proxy/network/integration/v1`` or hands it to the
private client unchanged. Callers cannot tell which surface ran, by design:
every return value is re-read from the private API.

The two surfaces share one identity. Each private record carries an
``external_id`` equal to its Integration API UUID (verified for every network
and WLAN on a UCG-Fiber, UniFi Network 10.6.106, 2026-10-17), so a private
``_id`` resolves to a v1 id through a private list read, with no second
lookup table to drift.

When the private path is used instead:

- ``write_api="private"`` on the controller.
- The payload does not map exactly (see :mod:`integration_translate`).
- The record has no ``external_id``, or its v1 site cannot be resolved.
- The Integration API answers with a definitive 4xx. A 4xx means the console
  refused the request and changed nothing, so the private write is safe.
- A v1 collection route answers 404, which means this firmware predates it.
  That is remembered for the life of the process.

When it is not: a 5xx, a timeout, or a dropped connection after the request
was sent. Those leave the outcome unknown, and replaying the write on the
other surface could apply it twice, so the error propagates exactly as a
private-path failure would. A write that times out says so in plain words: the
outcome is unknown and the caller must check before retrying.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Literal

import httpx

from mcp_unifi.clients import integration_translate as tr
from mcp_unifi.clients.errors import (
    UniFiError,
    describe_error_body,
    error_fields,
    mark_gateway_ambiguous,
    parse_json_body,
)
from mcp_unifi.clients.ids import path_segment
from mcp_unifi.clients.retry import request_with_retry
from mcp_unifi.models import UniFiRecord

if TYPE_CHECKING:  # avoids an import cycle with clients.unifi
    from mcp_unifi.clients.unifi import UniFiClient

logger = logging.getLogger("mcp_unifi.integration")

WriteApi = Literal["auto", "private"]
ZoneFirewallState = Literal["configured", "legacy", "unsupported", "disabled"]

#: The 400 code a site still on legacy rulesets returns from v1 firewall routes.
ZBF_NOT_CONFIGURED = "api.firewall.zone-based-firewall-not-configured"

#: Seconds a v1 WRITE (POST, PUT, PATCH, DELETE) waits for the console. UniFi
#: Network before 11.1.58 could stall an Integration API request for up to 40 s
#: (fixed in the 11.1.58 release notes), and the console may still apply a
#: write that stalled, so the wait must outlast the stall. The client's own 15 s
#: stays for reads, and the connect phase stays short so an unreachable console
#: still fails fast.
V1_WRITE_TIMEOUT_SECONDS = 60.0
_V1_CONNECT_TIMEOUT_SECONDS = 15.0
_V1_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: Page size for v1 list reads, and the most pages :meth:`_list_all` reads.
_PAGE_LIMIT = 200
_MAX_PAGES = 50


def _created_id(created: Any, what: str) -> str:
    """The ``id`` of a record the Integration API just created, or raise.

    A 2xx on a create means the console made the object. If the body then
    carries no ``id`` there is nothing safe left to do: the private-API
    fallback exists for a 4xx, where the console changed nothing, and taking
    it here would create the object a second time. Raising is the only
    outcome that leaves one object and tells the caller the truth.
    """
    v1_id = created.get("id") if isinstance(created, dict) else None
    if isinstance(v1_id, str) and v1_id:
        return v1_id
    error = UniFiError(
        f"Integration API accepted the {what} create but returned no id; not retried on "
        f"the private API because the console may already hold the new {what}"
    )
    # A caller that rolls back must say the object may be there, not that
    # everything was undone.
    error.outcome_unknown = True
    raise error


class IntegrationRejectedError(UniFiError):
    """The Integration API answered 4xx: the console refused and changed nothing."""

    def __init__(self, message: str, status: int, code: str | None, detail: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        #: The console's own ``message`` field: names the fields it wanted.
        self.detail = detail


class CreatedButUnreadError(UniFiError):
    """A v1 create landed, but its private record could not be read back.

    The object exists on the console. Returning a record without a private
    ``_id`` would leave the caller nothing to address it by, and falling back
    to the private API would create it twice, so this carries the v1 id
    instead: a caller that rolls back can find the private record by its
    ``external_id`` once the private API shows it.
    """

    def __init__(self, what: str, v1_id: str, reason: str) -> None:
        super().__init__(
            f"the {what} was created through the Integration API (v1 id {v1_id}) but its "
            f"private record could not be read back ({reason}); it exists on the console "
            f"and was not created a second time"
        )
        self.what = what
        self.v1_id = v1_id


class IntegrationWrites:
    """Per-controller router for network and WLAN writes, plus zone policies.

    Zone policies (ADR 0009) are Integration-API-only; see that section.
    """

    def __init__(self, client: UniFiClient, write_api: WriteApi = "auto") -> None:
        self.client = client
        self.write_api = write_api
        self._site_id: str | None = None
        #: Collections whose v1 route answered 404 on this firmware.
        self._absent: set[str] = set()

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------

    async def _request(self, method: str, path: str, json: dict[str, Any] | None = None) -> Any:
        url = f"{self.client._base}/integration/v1{path}"
        is_write = method.upper() not in _V1_READ_METHODS
        # A write that fails after it was sent comes back marked outcome
        # unknown (request_with_retry); one that never connected does not.
        resp = await request_with_retry(
            self.client._client,
            method,
            url,
            logger=logger,
            service=f"UniFi Integration {path}",
            error_cls=UniFiError,
            json=json,
            timeout=(
                httpx.Timeout(
                    V1_WRITE_TIMEOUT_SECONDS,
                    connect=_V1_CONNECT_TIMEOUT_SECONDS,
                    pool=_V1_CONNECT_TIMEOUT_SECONDS,
                )
                if is_write
                else None
            ),
        )
        if 400 <= resp.status_code < 500:
            # Same scrubbing as the message: ``detail`` is logged by _fallback
            # under a key the log redactor does not treat as sensitive.
            code, message = error_fields(resp, json)
            detail = message or ""
            raise IntegrationRejectedError(
                (
                    f"UniFi Integration {method} {path} returned {resp.status_code}"
                    f"{describe_error_body(resp, json)}"
                ),
                resp.status_code,
                code,
                detail,
            )
        if resp.status_code >= 500:
            error = UniFiError(
                f"UniFi Integration {method} {path} returned {resp.status_code}"
                f"{describe_error_body(resp, json)}"
            )
            mark_gateway_ambiguous(error, method, resp.status_code, read=not is_write)
            raise error
        if not resp.content:
            return None
        return parse_json_body(resp, f"UniFi Integration {method} {path}", writes=is_write)

    async def _site(self) -> str | None:
        if self._site_id is None:
            body = await self._request("GET", "/sites?limit=200")
            sites = body.get("data") if isinstance(body, dict) else None
            if not isinstance(sites, list):
                # Read as "no such site", this would send a legacy firewall
                # rule to a site that may be zone-based.
                raise UniFiError(
                    "UniFi Integration GET /sites returned no list of sites; "
                    "the console's API may have changed"
                )
            for site in sites:
                if isinstance(site, dict) and site.get("internalReference") == self.client.site:
                    sid = site.get("id")
                    if isinstance(sid, str):
                        self._site_id = sid
        return self._site_id

    # ------------------------------------------------------------------
    # Lookups
    # ------------------------------------------------------------------

    @staticmethod
    def _external_id(records: list[UniFiRecord], private_id: str) -> str | None:
        for record in records:
            if record.get("_id") == private_id:
                ext = record.get("external_id")
                return ext if isinstance(ext, str) and ext else None
        return None

    @staticmethod
    def _by_external(records: list[UniFiRecord], external_id: str) -> UniFiRecord | None:
        for record in records:
            if record.get("external_id") == external_id:
                return record
        return None

    @staticmethod
    def _by_private(records: list[UniFiRecord], private_id: str) -> UniFiRecord | None:
        for record in records:
            if record.get("_id") == private_id:
                return record
        return None

    async def _read_back_created(
        self, lister: Callable[[], Awaitable[list[UniFiRecord]]], v1_id: str, what: str
    ) -> UniFiRecord:
        """The private record a v1 create just made, or :class:`CreatedButUnreadError`."""
        try:
            records = await lister()
        except UniFiError as exc:
            raise CreatedButUnreadError(what, v1_id, f"list failed: {exc}") from exc
        record = self._by_external(records, v1_id)
        if record is None or not isinstance(record.get("_id"), str) or not record["_id"]:
            raise CreatedButUnreadError(what, v1_id, "no private record carries that id yet")
        return record

    async def _default_ap_group(self) -> str | None:
        for group in await self.client.list_ap_groups():
            if isinstance(group, dict) and group.get("attr_hidden_id") == "default":
                gid = group.get("_id")
                return gid if isinstance(gid, str) else None
        return None

    def _enabled(self, collection: str) -> bool:
        return self.write_api == "auto" and collection not in self._absent

    def _fallback(self, op: str, exc: IntegrationRejectedError, collection: str) -> None:
        if exc.status == 404 and op == "create":
            self._absent.add(collection)
        logger.warning(
            "Integration API refused %s %s; using the private API",
            op,
            collection,
            extra={"status": exc.status, "code": exc.code, "detail": exc.detail},
        )

    def _used(self, op: str, collection: str, v1_id: str) -> None:
        logger.info(
            "%s %s via the Integration API",
            op,
            collection,
            extra={"write_api": "integration", "v1_id": v1_id},
        )

    # ------------------------------------------------------------------
    # Networks
    # ------------------------------------------------------------------

    async def create_network(self, payload: dict[str, Any]) -> UniFiRecord:
        body = tr.network_create_body(payload) if self._enabled("networks") else None
        if body is not None:
            try:
                site = await self._site()
                if site is not None:
                    created = await self._request("POST", f"/sites/{site}/networks", json=body)
                    v1_id = _created_id(created, "network")
                    self._used("create", "networks", v1_id)
                    return await self._read_back_created(
                        self.client.list_networks, v1_id, "network"
                    )
            except IntegrationRejectedError as exc:
                self._fallback("create", exc, "networks")
        return await self.client.create_network(payload)

    @staticmethod
    async def _read_back_updated(
        lister: Callable[[], Awaitable[list[UniFiRecord]]], private_id: str, patch: dict[str, Any]
    ) -> UniFiRecord:
        """The private record after a PUT that landed, or what was written.

        The change is on the console by now. A failed read here must not turn
        into "update failed", nor a record missing from the list into "not
        found": both invite a retry of a change already made.
        """
        try:
            for record in await lister():
                if record.get("_id") == private_id:
                    return record
        except UniFiError as exc:
            logger.warning("update landed but could not be read back", extra={"error": str(exc)})
        return {"_id": private_id, **patch}

    async def update_network(self, network_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        if self._enabled("networks"):
            try:
                # A v1 PUT replaces the record from a v1 readback, which has no
                # field for anything private-only (a guest purpose, say). Only a
                # record v1 could have created is safe to send that way.
                record = self._by_private(await self.client.list_networks(), network_id)
                v1_id = (
                    self._external_id([record], network_id)
                    if record is not None and tr.network_update_maps(record)
                    else None
                )
                site = await self._site() if v1_id else None
                if v1_id and site:
                    url = f"/sites/{site}/networks/{path_segment(v1_id, 'network_id')}"
                    current = await self._request("GET", url)
                    body = (
                        tr.network_put_body(current, patch) if isinstance(current, dict) else None
                    )
                    if body is not None:
                        await self._request("PUT", url, json=body)
                        self._used("update", "networks", v1_id)
                        return await self._read_back_updated(
                            self.client.list_networks, network_id, patch
                        )
            except IntegrationRejectedError as exc:
                self._fallback("update", exc, "networks")
        return await self.client.update_network(network_id, patch)

    async def delete_network(self, network_id: str) -> bool:
        if self._enabled("networks"):
            try:
                v1_id = self._external_id(await self.client.list_networks(), network_id)
                site = await self._site() if v1_id else None
                if v1_id and site:
                    seg = path_segment(v1_id, "network_id")
                    await self._request("DELETE", f"/sites/{site}/networks/{seg}")
                    self._used("delete", "networks", v1_id)
                    return True
            except IntegrationRejectedError as exc:
                self._fallback("delete", exc, "networks")
        return await self.client.delete_network(network_id)

    # ------------------------------------------------------------------
    # WLANs
    # ------------------------------------------------------------------

    async def create_wlan(self, payload: dict[str, Any]) -> UniFiRecord:
        if self._enabled("wifi"):
            try:
                net_id = payload.get("networkconf_id")
                v1_net = (
                    self._external_id(await self.client.list_networks(), net_id)
                    if isinstance(net_id, str)
                    else None
                )
                body = tr.wlan_create_body(
                    payload,
                    v1_network_id=v1_net,
                    default_ap_group_id=await self._default_ap_group() if v1_net else None,
                )
                site = await self._site() if body is not None else None
                if body is not None and site is not None:
                    created = await self._request(
                        "POST", f"/sites/{site}/wifi/broadcasts", json=body
                    )
                    v1_id = _created_id(created, "WLAN")
                    self._used("create", "wifi", v1_id)
                    return await self._read_back_created(self.client.list_wlans, v1_id, "WLAN")
            except IntegrationRejectedError as exc:
                self._fallback("create", exc, "wifi")
        return await self.client.create_wlan(payload)

    async def update_wlan(self, wlan_id: str, patch: dict[str, Any]) -> UniFiRecord | None:
        if self._enabled("wifi"):
            try:
                # Same rule as networks: a guest or enterprise WLAN carries
                # settings a v1 readback cannot round-trip, so it stays private.
                record = self._by_private(await self.client.list_wlans(), wlan_id)
                v1_id = (
                    self._external_id([record], wlan_id)
                    if record is not None and tr.wlan_update_maps(record)
                    else None
                )
                site = await self._site() if v1_id else None
                v1_net: str | None = None
                if isinstance(patch.get("networkconf_id"), str):
                    v1_net = self._external_id(
                        await self.client.list_networks(), patch["networkconf_id"]
                    )
                if v1_id and site:
                    url = f"/sites/{site}/wifi/broadcasts/{path_segment(v1_id, 'wlan_id')}"
                    current = await self._request("GET", url)
                    body = (
                        tr.wlan_put_body(current, patch, v1_network_id=v1_net)
                        if isinstance(current, dict)
                        else None
                    )
                    if body is not None:
                        await self._request("PUT", url, json=body)
                        self._used("update", "wifi", v1_id)
                        return await self._read_back_updated(self.client.list_wlans, wlan_id, patch)
            except IntegrationRejectedError as exc:
                self._fallback("update", exc, "wifi")
        return await self.client.update_wlan(wlan_id, patch)

    async def delete_wlan(self, wlan_id: str) -> bool:
        if self._enabled("wifi"):
            try:
                v1_id = self._external_id(await self.client.list_wlans(), wlan_id)
                site = await self._site() if v1_id else None
                if v1_id and site:
                    seg = path_segment(v1_id, "wlan_id")
                    await self._request("DELETE", f"/sites/{site}/wifi/broadcasts/{seg}")
                    self._used("delete", "wifi", v1_id)
                    return True
            except IntegrationRejectedError as exc:
                self._fallback("delete", exc, "wifi")
        return await self.client.delete_wlan(wlan_id)

    # ------------------------------------------------------------------
    # Zone-Based Firewall (ADR 0009)
    # ------------------------------------------------------------------
    #
    # Unlike networks and WLANs, nothing here falls back to the private API.
    # The private v2 write payloads for zone policies are undocumented, and a
    # site with no zones cannot be probed for them, so a fallback would be a
    # guess. A 4xx propagates with the console's own message instead.

    async def zone_firewall_state(self) -> ZoneFirewallState:
        """Whether this site runs the Zone-Based Firewall, read from v1.

        ``configured`` when ``firewall/zones`` answers 200; ``legacy`` when it
        answers 400 ``api.firewall.zone-based-firewall-not-configured`` (seen
        live on Network 10.6.106 before migration); ``unsupported`` when the
        route or the site is missing, including a console whose ``/sites``
        answers 404 because it has no Integration API at all; ``disabled``
        under ``write_api=private``, which never sends the request. Not
        cached: a site can migrate while the server runs. A 401 or 403 raises
        as a credential problem, and a 5xx or timeout raises, so a caller
        about to write stops before writing anything.
        """
        if self.write_api != "auto":
            return "disabled"
        try:
            site = await self._site()
            if site is None:
                return "unsupported"
            await self._request("GET", f"/sites/{site}/firewall/zones?limit=1")
        except IntegrationRejectedError as exc:
            if exc.status in (401, 403):
                raise IntegrationRejectedError(
                    f"Integration API refused this controller's credentials ({exc.status}) "
                    f"while reading the firewall model; check that the API key may use "
                    f"the Integration API: {exc}",
                    exc.status,
                    exc.code,
                    exc.detail,
                ) from exc
            if exc.code == ZBF_NOT_CONFIGURED:
                return "legacy"
            if exc.status == 404:
                return "unsupported"
            raise
        return "configured"

    async def _zbf_site(self) -> str:
        if self.write_api != "auto":
            raise UniFiError(
                "Zone-Based Firewall writes go through the Integration API only, "
                "and this controller is set to write_api=private"
            )
        site = await self._site()
        if site is None:
            raise UniFiError(
                f"Integration API has no site with internalReference {self.client.site!r}"
            )
        return site

    async def _list_all(self, path: str) -> list[UniFiRecord]:
        """Every record of a paged v1 list, or an error; never part of it as all of it.

        Pages by ``offset``. Stops at ``totalCount``, or, when a body leaves
        it out, at the first page shorter than the limit. A page that repeats
        the one before (a console ignoring ``offset``), a body that is not a
        page, or more than :data:`_MAX_PAGES` pages raises: a restore plans
        creates from this list, and a policy missing from it would be created
        twice.
        """
        records: list[UniFiRecord] = []
        offset = 0
        previous: list[Any] | None = None
        for _ in range(_MAX_PAGES):
            body = await self._request("GET", f"{path}?limit={_PAGE_LIMIT}&offset={offset}")
            page = body.get("data") if isinstance(body, dict) else None
            if not isinstance(page, list):
                raise UniFiError(
                    f"UniFi Integration GET {path} returned no page of records "
                    f"({type(body).__name__}); the console's API may have changed"
                )
            if page and page == previous:
                raise UniFiError(
                    f"UniFi Integration GET {path} answered offset {offset} with the page "
                    "before it; the list cannot be read whole"
                )
            records.extend(r for r in page if isinstance(r, dict))
            offset += len(page)
            total = body.get("totalCount")
            if isinstance(total, int):
                if offset >= total:
                    return records
                if not page:
                    raise UniFiError(
                        f"UniFi Integration GET {path} reports {total} records but returned "
                        f"{offset}; refusing to report part of the list as all of it"
                    )
            elif len(page) < _PAGE_LIMIT:
                return records
            previous = page
        raise UniFiError(
            f"UniFi Integration GET {path} ran past {_MAX_PAGES} pages; "
            "refusing to report part of the list as all of it"
        )

    async def list_firewall_zones(self) -> list[UniFiRecord]:
        site = await self._zbf_site()
        return await self._list_all(f"/sites/{site}/firewall/zones")

    async def list_firewall_policies(self) -> list[UniFiRecord]:
        site = await self._zbf_site()
        return await self._list_all(f"/sites/{site}/firewall/policies")

    async def get_firewall_policy(self, policy_id: str) -> UniFiRecord | None:
        site = await self._zbf_site()
        seg = path_segment(policy_id, "policy_id")
        try:
            record = await self._request("GET", f"/sites/{site}/firewall/policies/{seg}")
        except IntegrationRejectedError as exc:
            if exc.status == 404:
                return None
            raise
        return record if isinstance(record, dict) else None

    async def create_firewall_policy(self, body: dict[str, Any]) -> UniFiRecord:
        site = await self._zbf_site()
        created = await self._request("POST", f"/sites/{site}/firewall/policies", json=body)
        self._used("create", "firewall/policies", _created_id(created, "firewall policy"))
        return created if isinstance(created, dict) else {}

    async def update_firewall_policy(self, policy_id: str, body: dict[str, Any]) -> UniFiRecord:
        site = await self._zbf_site()
        seg = path_segment(policy_id, "policy_id")
        updated = await self._request("PUT", f"/sites/{site}/firewall/policies/{seg}", json=body)
        self._used("update", "firewall/policies", policy_id)
        return updated if isinstance(updated, dict) else {}

    async def delete_firewall_policy(self, policy_id: str) -> bool:
        site = await self._zbf_site()
        seg = path_segment(policy_id, "policy_id")
        await self._request("DELETE", f"/sites/{site}/firewall/policies/{seg}")
        self._used("delete", "firewall/policies", policy_id)
        return True
