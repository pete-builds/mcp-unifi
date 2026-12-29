"""An in-memory UniFi console that speaks HTTP, for contract tests.

``StubBackend`` answers tool calls without a request ever being built, so a
tool test in stub mode cannot see a wrong path, a wrong body or an envelope
the client reads badly. This console sits on the other side of the real
``UniFiClient``: it stores records per collection and answers the routes the
client uses, with the status codes and envelopes the project has seen on a
real console (the docstrings in ``clients/unifi.py`` and the probe notes in
ADR 0005 and the changelog name them):

* ``/rest/<collection>`` wraps records in ``{"meta", "data"}``; a ``PUT``
  merges the body into the stored record; a ``DELETE`` answers an empty
  ``data`` list; an unknown id is a 404 ``api.err.NotFound``.
* ``/rest/user`` accepts GET, POST and PUT only (issue #124), and a POST for a
  MAC that already has a record is refused with ``api.err.MacUsed``.
* the v2 routes answer bare lists and objects, with no envelope.

It is a model, not a recording: it knows nothing a console might refuse. A
body a real console would reject is accepted here.
"""

from __future__ import annotations

import copy
import json
import re
import uuid
from typing import Any

import httpx

from mcp_unifi.clients.stubs import StubState

_PREFIX = "/proxy/network/"
_PRIVATE = "api/s/default"
_V2 = "v2/api/site/default"

#: ``/rest/<name>`` or v2 ``/<name>`` to the ``StubState`` attribute that seeds it.
REST_COLLECTIONS: dict[str, str] = {
    "networkconf": "networks",
    "wlanconf": "wlans",
    "firewallrule": "firewall_rules",
    "firewallgroup": "firewall_groups",
    "routing": "routes",
    "dynamicdns": "dynamic_dns",
    "portconf": "port_profiles",
    "portforward": "port_forwards",
    "device": "devices",
}
V2_COLLECTIONS: dict[str, str] = {
    "trafficrules": "traffic_rules",
    "trafficroutes": "traffic_routes",
    "content-filtering": "content_filters",
    "apgroups": "ap_groups",
    "firewall/zone": "firewall_zones",
    "firewall-policies": "firewall_policies",
}

Record = dict[str, Any]


def _ok(data: list[Record]) -> httpx.Response:
    return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": data})


_NOT_FOUND = {"meta": {"rc": "error", "msg": "api.err.NotFound"}, "data": []}
_MAC_USED = {"meta": {"rc": "error", "msg": "api.err.MacUsed"}, "data": []}


class FakeConsole:
    """Seeded from a ``StubState`` so both backends start from the same records."""

    def __init__(self, seed: StubState) -> None:
        names = {*REST_COLLECTIONS.values(), *V2_COLLECTIONS.values()}
        self.store: dict[str, list[Record]] = {n: copy.deepcopy(getattr(seed, n)) for n in names}
        self.clients: list[Record] = copy.deepcopy(seed.clients)
        #: ``/list/user``: every known client, with its reservation if it holds one.
        self.users: list[Record] = copy.deepcopy(seed.dhcp_leases)
        held = {u["mac"] for u in self.users}
        self.users += [
            {k: c[k] for k in ("_id", "mac", "name", "hostname", "noted") if k in c}
            for c in self.clients
            if c["mac"] not in held
        ]
        self.settings: dict[str, Record] = copy.deepcopy(seed.settings)
        self.seed = copy.deepcopy(seed)
        #: ``(method, path below /proxy/network/, body)`` of every request.
        self.requests: list[tuple[str, str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix(_PREFIX)
        body = json.loads(request.content) if request.content else None
        self.requests.append((request.method, path, body))
        if path.startswith(f"{_V2}/"):
            answer = self._v2(request.method, path.removeprefix(f"{_V2}/"), body)
        elif path.startswith(f"{_PRIVATE}/"):
            answer = self._private(request.method, path.removeprefix(f"{_PRIVATE}/"), body)
        else:
            answer = None
        return answer or httpx.Response(404, json=_NOT_FOUND)

    def _private(self, method: str, path: str, body: Any) -> httpx.Response | None:
        if match := re.fullmatch(r"rest/(\w+)(?:/([^/]+))?", path):
            name, record_id = match.groups()
            if name == "setting":
                return _ok([self.settings[record_id]] if record_id in self.settings else [])
            if name == "user" and method == "DELETE":
                return None
            taken = method == "POST" and any(u["mac"] == body.get("mac") for u in self.users)
            if name == "user" and taken:
                return httpx.Response(400, json=_MAC_USED)
            if name != "user" and name not in REST_COLLECTIONS:
                return None
            rows = self.users if name == "user" else self.store[REST_COLLECTIONS[name]]
            changed = self._crud(rows, method, record_id, body)
            return None if changed is None else _ok(changed)
        if method == "POST" and (match := re.fullmatch(r"set/setting/(\w+)", path)):
            key = match.group(1)
            self.settings.setdefault(key, {"_id": str(uuid.uuid4()), "key": key}).update(body)
            return _ok([self.settings[key]])
        reads: dict[tuple[str, str], list[Record]] = {
            ("GET", "stat/device"): self.store["devices"],
            ("GET", "stat/sta"): self.clients,
            ("GET", "list/user"): self.users,
            ("GET", "stat/health"): self.seed.health,
            ("GET", "stat/sysinfo"): [self.seed.sysinfo],
            ("GET", "stat/anomalies"): self.seed.anomalies,
            ("POST", "stat/report/archive.speedtest"): self._project(body),
            ("POST", "stat/session"): self._sessions(body),
        }
        if (method, path) in reads:
            return _ok(reads[method, path])
        if method == "POST" and path in ("cmd/stamgr", "cmd/devmgr"):
            return _ok(self._command(path, body))
        return None

    def _v2(self, method: str, path: str, body: Any) -> httpx.Response | None:
        if (method, path) == ("GET", "global/config/network"):
            return httpx.Response(200, json=self.seed.global_network_config)
        name, _, record_id = path.partition("/")
        if path in V2_COLLECTIONS:
            name, record_id = path, ""
        if name not in V2_COLLECTIONS:
            return None
        rows = self._crud(self.store[V2_COLLECTIONS[name]], method, record_id, body)
        if rows is None:
            return None
        if method == "GET":
            return httpx.Response(200, json=rows)
        return httpx.Response(200, json=rows[0]) if rows else httpx.Response(204)

    def _command(self, path: str, body: Any) -> list[Record]:
        """Apply a station or device command to the record its ``mac`` names."""
        effects: dict[str, Record] = {
            "block-sta": {"blocked": True},
            "unblock-sta": {"blocked": False},
            "set-locate": {"locating": True},
            "unset-locate": {"locating": False},
            "restart": {"state": 5},
        }
        rows = self.clients if path == "cmd/stamgr" else self.store["devices"]
        target = next((r for r in rows if r["mac"] == body.get("mac")), None)
        if target is None or body["cmd"] not in effects:
            return []
        target.update(effects[body["cmd"]])
        return [target]

    @staticmethod
    def _crud(
        rows: list[Record], method: str, record_id: str | None, body: Any
    ) -> list[Record] | None:
        if method == "GET" and not record_id:
            return rows
        if method == "POST" and not record_id:
            rows.append({"_id": str(uuid.uuid4()), **body})
            return [rows[-1]]
        found = next((r for r in rows if r["_id"] == record_id), None)
        if found is None:
            return None
        if method == "PUT":
            found.update(body)
            return [found]
        if method == "DELETE":
            rows.remove(found)
            return []
        return None

    def _project(self, body: Any) -> list[Record]:
        """``archive.speedtest`` returns only ``_id`` and the ``attrs`` asked for."""
        if not isinstance(body, dict) or "attrs" not in body:
            return []
        wanted = {"_id", *body["attrs"]}
        return [{k: v for k, v in r.items() if k in wanted} for r in self.seed.speedtest_results]

    def _sessions(self, body: Any) -> list[Record]:
        """``stat/session`` filters by window and MAC; order and size are the caller's job."""
        if not isinstance(body, dict) or "start" not in body:
            return []
        return [
            r
            for r in reversed(self.seed.sessions)
            if body["start"] <= r["assoc_time"] <= body["end"]
            and body.get("mac", r["mac"]) == r["mac"]
        ]
