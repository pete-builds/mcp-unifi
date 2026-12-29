"""Probe which resources the official UniFi Integration API exposes on a console.

ADR 0005 keeps every write on the private Network API because, when it was
written, the official Integration API (``/proxy/network/integration/v1``)
exposed only devices and clients. Its reversal condition is a live re-probe,
not release notes. This script is that re-probe, made repeatable.

It is read-only by construction: every request it sends is a GET. It never
prints the API key or a response body. What it prints is status codes, item
counts, the first item's field names, the error ``code`` from a 4xx envelope,
and network and firewall-zone names for the cross-check against the private
API this server uses today.

Two controls run first, because without them a 404 and a missing feature look
identical:

- a request with a deliberately wrong API key must be rejected (401/403);
- a request to a route that cannot exist must return 404.

If either control fails, the results are not trustworthy and the script exits 2.

Configuration uses the single-controller env vars the server reads:
``UNIFI_HOST``, ``UNIFI_PORT`` (default 443), ``UNIFI_SITE`` (default
``default``), ``UNIFI_API_KEY`` or ``UNIFI_API_KEY_FILE``, ``UNIFI_VERIFY_SSL``
(default false, per ADR 0003) and ``UNIFI_PINNED_CERT``. It depends only on the
standard library and ``httpx``, so it runs from a checkout or piped into a
running container, which already holds the env vars:

    python scripts/probe_integration_api.py
    python scripts/probe_integration_api.py --json
    docker exec -i mcp-unifi python - < scripts/probe_integration_api.py

``--capture`` records what the console answered, for a test fixture. It runs
the same controls, reads a fixed list of routes with GET, removes everything
that identifies the site, and prints JSON to stdout. ``docs/compatibility-testing.md``
says how to run it and what to check before sharing the file.

    python scripts/probe_integration_api.py --capture --console UDM-SE > capture.json

A field name or value that ``mcp_unifi`` itself does not contain is replaced,
and listed on stderr. ``--allow TEXT`` keeps one after you have read it.

Exit codes: 0 probe ran and both controls held; 1 configuration error or the
site could not be resolved; 2 a control failed; 3 the capture did not pass its
own check, so nothing was printed.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import ssl
import sys
from pathlib import Path
from typing import Any

import httpx

#: Official v1 list endpoints, relative to ``/v1/sites/{siteId}/``. Taken from
#: developer.ui.com for UniFi Network 10.6.106. ``devices`` and ``clients`` are
#: the two ADR 0005 found on 10.4.57; the rest are what a re-probe looks for.
V1_RESOURCES: tuple[str, ...] = (
    "devices",
    "clients",
    "networks",
    "wifi/broadcasts",
    "firewall/zones",
    "firewall/policies",
    "acl-rules",
    "dns/policies",
    "traffic-matching-lists",
    "wans",
    "vpn/servers",
    "vpn/site-to-site-tunnels",
    "radius/profiles",
    "device-tags",
    "hotspot/vouchers",
)

CONTROL_KEY = "invalid-control-key"  # deliberately wrong, never a secret
CONTROL_ROUTE = "definitely-not-a-route"

EXIT_OK = 0
EXIT_CONFIG = 1
EXIT_CONTROL_FAILED = 2
EXIT_NOT_CLEAN = 3

#: Routes ``--capture`` reads, below ``/proxy/network``. Lists and status only:
#: nothing here takes an argument, starts a job or marks anything as read.
CAPTURE_ROUTES: tuple[str, ...] = (
    "/api/s/{site}/stat/sysinfo",
    "/api/s/{site}/stat/health",
    "/api/s/{site}/stat/device",
    "/api/s/{site}/stat/sta",
    "/api/s/{site}/list/user",
    "/api/s/{site}/rest/networkconf",
    "/api/s/{site}/rest/wlanconf",
    "/api/s/{site}/rest/firewallrule",
    "/api/s/{site}/rest/firewallgroup",
    "/api/s/{site}/rest/portconf",
    "/api/s/{site}/rest/portforward",
    "/api/s/{site}/rest/routing",
    "/v2/api/site/{site}/firewall/zone",
    "/v2/api/site/{site}/firewall-policies",
    "/v2/api/site/{site}/trafficrules",
    "/v2/api/site/{site}/trafficroutes",
    "/v2/api/site/{site}/content-filtering",
    "/v2/api/site/{site}/apgroups",
    *(f"/integration/v1/sites/{{site_id}}/{resource}" for resource in V1_RESOURCES),
)

CAPTURE_FORMAT = "mcp-unifi-capture"
CAPTURE_VERSION = 1
#: Entries kept from any one list. A fixture needs the shape, not the site.
CAPTURE_LIST_LIMIT = 5


class ProbeError(Exception):
    """Configuration or site-resolution failure; the probe cannot run."""


class NotCleanError(Exception):
    """A capture holds text the sanitiser did not produce or allow."""


def classify(status: int) -> str:
    """Name what a status code says about whether a resource exists.

    A 4xx other than 401/403/404 means the route answered and refused this
    request, for example ``api.firewall.zone-based-firewall-not-configured``.
    That is a route that exists, which is the distinction the 404 control is
    there to make.
    """
    if status == 200:
        return "present"
    if status == 404:
        return "absent"
    if status in (401, 403):
        return "denied"
    if 400 <= status < 500:
        return "present-not-configured"
    return "error"


def _json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


def _items(body: Any) -> tuple[list[dict[str, Any]], int | None]:
    """Pull the record list and total out of either envelope shape.

    The Integration API pages as ``{"data": [...], "totalCount": N}``; the
    private API wraps as ``{"data": [...]}``; some v2 routes return a bare list.
    """
    if isinstance(body, list):
        return [x for x in body if isinstance(x, dict)], len(body)
    if isinstance(body, dict) and isinstance(body.get("data"), list):
        data = [x for x in body["data"] if isinstance(x, dict)]
        total = body.get("totalCount")
        return data, total if isinstance(total, int) else len(data)
    return [], None


def _error_code(body: Any) -> str | None:
    if isinstance(body, dict):
        code = body.get("code")
        if isinstance(code, str):
            return code
    return None


def _names(records: list[dict[str, Any]]) -> set[str]:
    return {r["name"] for r in records if isinstance(r.get("name"), str)}


def _site_id(client: httpx.Client, v1: str, site: str) -> str:
    """The UUID the Integration API uses for ``site``, or :class:`ProbeError`."""
    sites_resp = client.get(f"{v1}/sites", params={"limit": 200})
    sites, _ = _items(_json(sites_resp))
    site_id = next(
        (s.get("id") for s in sites if s.get("internalReference") == site),
        None,
    )
    if not isinstance(site_id, str):
        raise ProbeError(
            f"GET /v1/sites returned {sites_resp.status_code} with {len(sites)} site(s); "
            f"none has internalReference {site!r}. The Integration API addresses sites "
            f"by UUID, so nothing past this point can be probed."
        )
    return site_id


def probe(client: httpx.Client, base: str, site: str) -> dict[str, Any]:
    """Run the controls, the v1 sweep and the private-API cross-check.

    ``client`` must already carry the real ``X-API-Key`` header. ``base`` is
    ``https://<host>:<port>/proxy/network``. Returns a JSON-serialisable report
    holding no response bodies and no key.
    """
    v1 = f"{base}/integration/v1"
    report: dict[str, Any] = {"controls": {}, "v1": {}, "cross_check": {}}
    controls = report["controls"]

    bogus = client.get(f"{v1}/info", headers={"X-API-Key": CONTROL_KEY})
    controls["bogus_key_status"] = bogus.status_code
    controls["bogus_key_rejected"] = bogus.status_code in (401, 403)

    info = client.get(f"{v1}/info")
    info_body = _json(info)
    report["info_status"] = info.status_code
    report["application_version"] = (
        info_body.get("applicationVersion") if isinstance(info_body, dict) else None
    )

    site_id = _site_id(client, v1, site)

    route = client.get(f"{v1}/sites/{site_id}/{CONTROL_ROUTE}")
    controls["bogus_route_status"] = route.status_code
    controls["bogus_route_absent"] = route.status_code == 404
    controls["passed"] = controls["bogus_key_rejected"] and controls["bogus_route_absent"]

    records: dict[str, list[dict[str, Any]]] = {}
    for resource in V1_RESOURCES:
        resp = client.get(f"{v1}/sites/{site_id}/{resource}", params={"limit": 200})
        body = _json(resp)
        items, total = _items(body) if resp.status_code == 200 else ([], None)
        records[resource] = items
        report["v1"][resource] = {
            "status": resp.status_code,
            "verdict": classify(resp.status_code),
            "total": total,
            "error_code": None if resp.status_code == 200 else _error_code(body),
            "fields": sorted(items[0].keys()) if items else [],
        }

    cross = report["cross_check"]
    priv = f"{base}/api/s/{site}"
    v2 = f"{base}/v2/api/site/{site}"

    resp = client.get(f"{priv}/rest/networkconf")
    nets, _ = _items(_json(resp))
    a, b = _names(records["networks"]), _names(nets)
    cross["networks"] = {
        "private_status": resp.status_code,
        "v1": len(records["networks"]),
        "private": len(nets),
        "only_in_v1": sorted(a - b),
        "only_in_private": sorted(b - a),
    }

    # WLAN names only as a match flag and an overlap count. SSIDs are not
    # secret, but there is no diagnostic need to print them.
    resp = client.get(f"{priv}/rest/wlanconf")
    wlans, _ = _items(_json(resp))
    a, b = _names(records["wifi/broadcasts"]), _names(wlans)
    cross["wlans"] = {
        "private_status": resp.status_code,
        "v1": len(records["wifi/broadcasts"]),
        "private": len(wlans),
        "same_names": a == b,
        "overlap": len(a & b),
    }

    resp = client.get(f"{v2}/firewall/zone")
    zones, _ = _items(_json(resp))
    a, b = _names(records["firewall/zones"]), _names(zones)
    cross["firewall_zones"] = {
        "private_status": resp.status_code,
        "v1": len(records["firewall/zones"]),
        "private": len(zones),
        "only_in_v1": sorted(a - b),
        "only_in_private": sorted(b - a),
    }

    resp = client.get(f"{v2}/firewall-policies")
    policies, _ = _items(_json(resp))
    cross["firewall_policies"] = {
        "private_status": resp.status_code,
        "v1": len(records["firewall/policies"]),
        "private": len(policies),
    }
    return report


def render(report: dict[str, Any]) -> str:
    """Format a report for a terminal. Holds only what ``probe`` put in it."""
    c = report["controls"]
    lines = [
        f"UniFi Network {report['application_version']} (GET /v1/info -> {report['info_status']})",
        "",
        "controls",
        f"  wrong key   -> {c['bogus_key_status']} "
        f"({'rejected' if c['bogus_key_rejected'] else 'NOT REJECTED'}, expect 401/403)",
        f"  fake route  -> {c['bogus_route_status']} "
        f"({'absent' if c['bogus_route_absent'] else 'NOT 404'}, expect 404)",
        "",
        "official Integration API v1, /v1/sites/{siteId}/...",
    ]
    for resource, r in report["v1"].items():
        detail = f"total={r['total']}" if r["status"] == 200 else f"code={r['error_code']}"
        lines.append(f"  {r['status']}  {resource:26s} {r['verdict']:23s} {detail}")
    x = report["cross_check"]
    lines += [
        "",
        "cross-check against the private API this server uses",
        f"  networks  v1={x['networks']['v1']} private={x['networks']['private']} "
        f"only-in-v1={x['networks']['only_in_v1']} "
        f"only-in-private={x['networks']['only_in_private']}",
        f"  wlans     v1={x['wlans']['v1']} private={x['wlans']['private']} "
        f"same-names={x['wlans']['same_names']} overlap={x['wlans']['overlap']}",
        f"  zones     v1={x['firewall_zones']['v1']} private={x['firewall_zones']['private']} "
        f"only-in-v1={x['firewall_zones']['only_in_v1']} "
        f"only-in-private={x['firewall_zones']['only_in_private']}",
        f"  policies  v1={x['firewall_policies']['v1']} "
        f"private={x['firewall_policies']['private']}",
    ]
    if not c["passed"]:
        lines += ["", "CONTROLS FAILED: the results above cannot be trusted."]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# --capture: a sanitised recording for a test fixture
# ---------------------------------------------------------------------------

_REDACTED = "<redacted>"
_MAC = re.compile(r"\A[0-9a-f]{2}(?:[:-]?[0-9a-f]{2}){5}\Z", re.IGNORECASE)
_UUID = re.compile(r"\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z", re.IGNORECASE)
_OBJECT_ID = re.compile(r"\A[0-9a-f]{24}\Z", re.IGNORECASE)
_VERSION = re.compile(r"\A\d{1,3}(?:\.\d{1,5}){2,3}\Z")
_NUMBER = re.compile(r"\A-?\d+(?:\.\d+)?\Z")
#: Names of a code a person types, which the server's own redaction misses.
_CODE = re.compile(r"(?:\A|[_-])(?:pin|otp)(?:\Z|[_-])|(?:Pin|Otp)(?:\Z|[A-Z])", re.ASCII)
_LITERAL = re.compile(r"""["']([A-Za-z_][A-Za-z0-9_.-]{0,63})["']""")
#: An unknown value the terminal may show. For any other, only its field is named.
_ENUM_LIKE = re.compile(r"\A[A-Za-z][A-Za-z_-]{0,31}\Z")
#: What the sanitiser itself writes. ``check_clean`` accepts these and nothing else.
_PLACEHOLDER = re.compile(
    r"\A(?:<redacted>|1|1\.5|(?:text|field)-\d+"
    r"|02:00:00(?::[0-9a-f]{2}){3}"
    r"|00000000-0000-4000-8000-\d{12}|0{12}\d{12}"
    r"|(?:10\.\d+\.\d+\.\d+|198\.(?:18|19)\.\d+\.\d+|2001:db8::[0-9a-f]+)(?:/\d{1,3})?)\Z"
)
#: Addresses that name no one.
_PLAIN_ADDRESSES = frozenset({"0.0.0.0", "::", "127.0.0.1", "::1", "255.255.255.255"})
#: Fields a person fills in. Their text goes even when it is a common word.
_FREE_TEXT = re.compile(
    r"name|note|desc|essid|ssid|label|alias|title|message|msg|\Anetworks?\Z", re.IGNORECASE
)
_LOCATION = re.compile(
    r"\A(?:lat|lng|lon)\Z|latitude|longitude|geo|address|city|country|timezone", re.IGNORECASE
)
#: The Integration API's paging envelope.
_PAGE_FIELDS = frozenset({"offset", "limit", "count", "totalCount"})
_BIG_NUMBER = 1_000_000


def known_words() -> frozenset[str]:
    """Every short quoted word in the installed ``mcp_unifi`` source.

    This is the allowlist for field names and enum values: text that is
    already public in this repository says nothing about a contributor's site.
    """
    try:
        import mcp_unifi
    except ImportError as exc:
        raise ProbeError(
            "--capture needs mcp_unifi importable; run inside the container or an "
            "installed checkout"
        ) from exc
    package = Path(str(mcp_unifi.__file__)).parent
    words: set[str] = set()
    for source in package.rglob("*.py"):
        words.update(_LITERAL.findall(source.read_text(encoding="utf-8")))
    return frozenset(words | _PAGE_FIELDS)


def _is_ports(text: str) -> bool:
    """Whether ``text`` is a port list such as ``80,443,8000-8100`` and nothing else."""
    ranges = [part.split("-") for part in text.split(",")]
    return all(
        len(ends) <= 2 and all(re.fullmatch(r"[0-9]{1,5}", e) and int(e) <= 65535 for e in ends)
        for ends in ranges
    )


def _cut(items: list[Any]) -> list[Any]:
    """The first few entries, and always the gateway: several tools need that one."""
    from mcp_unifi.modules.network.firmware import GATEWAY_TYPES

    kept = items[:CAPTURE_LIST_LIMIT]
    for item in items[CAPTURE_LIST_LIMIT:]:
        if isinstance(item, dict) and str(item.get("type")) in GATEWAY_TYPES:
            return [*kept[:-1], item]
    return kept


class Sanitiser:
    """Rewrites a response so that it keeps its shape and loses its site.

    Everything is replaced unless a rule keeps it. The same input text always
    gets the same replacement, so a client still points at its access point and
    a WLAN at its network.
    """

    def __init__(self, words: frozenset[str]) -> None:
        self.words = words
        #: ``(where, text)`` for text replaced only because nothing here knows it.
        #: The text is empty when it is not safe to repeat.
        self.unknown: set[tuple[str, str]] = set()
        self._seen: dict[str, dict[str, int]] = {}

    def _number(self, kind: str, text: str) -> int:
        seen = self._seen.setdefault(kind, {})
        return seen.setdefault(text.lower(), len(seen) + 1)

    def _is_secret(self, key: str) -> bool:
        from mcp_unifi.redaction import is_sensitive

        return key.lower().startswith("x_") or bool(_CODE.search(key)) or is_sensitive(key)

    def body(self, value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for name, item in value.items():
                if self._is_secret(name):
                    out[self._field(name)] = _REDACTED
                elif name in self.words:
                    out[name] = self.body(item, name)
                else:
                    out[self._field(name)] = self._shape_only(item)
            return out
        if isinstance(value, list):
            return [self.body(item, key) for item in _cut(value)]
        if isinstance(value, str):
            return self._text(value, key)
        return self._scalar(value, key)

    def _field(self, name: str) -> str:
        if name in self.words:
            return name
        self.unknown.add(("field", name))
        return f"field-{self._number('field', name)}"

    def _shape_only(self, value: Any) -> Any:
        """The value of an unknown field: its type, and nothing it says."""
        if isinstance(value, dict):
            return {self._field(k): self._shape_only(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._shape_only(v) for v in value[:CAPTURE_LIST_LIMIT]]
        if isinstance(value, str):
            return f"text-{self._number('text', value)}"
        if isinstance(value, bool) or value is None:
            return value
        return 1.5 if isinstance(value, float) else 1

    @staticmethod
    def _scalar(value: Any, key: str) -> Any:
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, float):
            return 1.5
        if _LOCATION.search(key):
            return 1
        return value if -200 <= value <= 65535 else _BIG_NUMBER

    def _text(self, text: str, key: str) -> str:
        if text == "":
            return text
        if _MAC.match(text):
            n = self._number("mac", re.sub("[:-]", "", text))
            return "02:00:00:" + ":".join(f"{n:06x}"[i : i + 2] for i in (0, 2, 4))
        if _UUID.match(text):
            return f"00000000-0000-4000-8000-{self._number('uuid', text):012d}"
        if _OBJECT_ID.match(text):
            return f"{self._number('object id', text):024d}"
        address = self._address(text)
        if address is not None:
            return address
        if "version" in key.lower() and _VERSION.match(text):
            return text
        if "port" in key.lower() and _is_ports(text):
            return text
        if _NUMBER.match(text):
            return "1.5" if "." in text else "1"
        if not (_FREE_TEXT.search(key) or _LOCATION.search(key)):
            if text in self.words:
                return text
            # Name the field either way: it is a word this project knows. Show
            # the value only when it cannot be a serial, a code or a host.
            shown = text if _ENUM_LIKE.match(text) else ""
            self.unknown.add((f"value of {key}", shown))
        return f"text-{self._number('text', text)}"

    def _address(self, text: str) -> str | None:
        """An address from a range no one owns, in the same family and prefix.

        A private network keeps its host part and gets a numbered ``10.x.y``,
        so a DHCP range stays inside its subnet.
        """
        host, slash, prefix = text.partition("/")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return None
        if slash and not prefix.isdigit():
            return None
        if text in _PLAIN_ADDRESSES:
            return text
        if ip.version == 6:
            mapped = f"2001:db8::{self._number('ipv6', str(ip)):x}"
        elif ip.is_private:
            n = self._number("subnet", host.rpartition(".")[0])
            mapped = f"10.{n // 256}.{n % 256}.{host.rpartition('.')[2]}"
        else:
            n = self._number("ipv4", host)
            mapped = f"198.{18 + n // 65536}.{n // 256 % 256}.{n % 256}"
        return mapped + slash + prefix


def _texts(value: Any, key: str = "") -> list[tuple[str, str]]:
    """Every string in ``value``, field names included, as ``(field, text)``."""
    if isinstance(value, dict):
        return [t for k, v in value.items() for t in [("", k), *_texts(v, k)]]
    if isinstance(value, list):
        return [t for v in value for t in _texts(v, key)]
    return [(key, value)] if isinstance(value, str) else []


def check_clean(bodies: Any, words: frozenset[str], api_key: str = "") -> None:
    """Raise :class:`NotCleanError` unless every string is accounted for.

    Separate from :class:`Sanitiser` on purpose: it looks only at the result,
    so a mistake in a rule above stops the capture instead of leaking.
    """
    if api_key and api_key.lower() in json.dumps(bodies, ensure_ascii=False).lower():
        raise NotCleanError("the API key is in the capture")
    for key, text in _texts(bodies):
        if text == "" or text in words or text in _PLAIN_ADDRESSES or _PLACEHOLDER.match(text):
            continue
        lowered = key.lower()
        if "version" in lowered and _VERSION.match(text):
            continue
        if "port" in lowered and _is_ports(text):
            continue
        raise NotCleanError(f"a value under {key!r} was not replaced")


def capture(
    client: httpx.Client,
    base: str,
    site: str,
    *,
    console: str,
    allow: frozenset[str] = frozenset(),
    api_key: str = "",
) -> tuple[dict[str, Any], set[tuple[str, str]]]:
    """Read :data:`CAPTURE_ROUTES` and return ``(capture, text nobody recognised)``."""
    v1 = f"{base}/integration/v1"
    site_id = _site_id(client, v1, site)
    info = _json(client.get(f"{v1}/info"))
    version = info.get("applicationVersion") if isinstance(info, dict) else None
    words = known_words() | allow
    clean = Sanitiser(words)
    responses = []
    for route in CAPTURE_ROUTES:
        params = {"limit": 200} if route.startswith("/integration/") else None
        resp = client.get(base + route.format(site=site, site_id=site_id), params=params)
        responses.append(
            {
                "method": "GET",
                "path": route,
                "status": resp.status_code,
                "total": _items(_json(resp))[1],
                "body": clean.body(_json(resp)),
            }
        )
    check_clean([r["body"] for r in responses], words, api_key)
    return {
        "format": CAPTURE_FORMAT,
        "format_version": CAPTURE_VERSION,
        "synthetic": False,
        "console": console,
        "allowed": sorted(allow),
        "network_version": version if _VERSION.match(str(version)) else None,
        "responses": responses,
    }, clean.unknown


def _env_flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _api_key() -> str:
    key_file = os.environ.get("UNIFI_API_KEY_FILE")
    if key_file:
        return Path(key_file).read_text(encoding="utf-8").strip()
    key = os.environ.get("UNIFI_API_KEY", "").strip()
    if not key:
        raise ProbeError("set UNIFI_API_KEY or UNIFI_API_KEY_FILE")
    return key


def _tls_verify() -> bool | ssl.SSLContext:
    pinned = os.environ.get("UNIFI_PINNED_CERT")
    if pinned:
        try:
            from mcp_unifi.tls import build_pinned_context, load_pinned_cert
        except ImportError as exc:
            raise ProbeError(
                "UNIFI_PINNED_CERT is set but mcp_unifi is not importable here; "
                "run inside the container or an installed checkout"
            ) from exc
        try:
            der = load_pinned_cert(Path(pinned).expanduser(), "UNIFI_PINNED_CERT")
        except ValueError as exc:
            raise ProbeError(str(exc)) from exc
        return build_pinned_context(der)
    return _env_flag("UNIFI_VERIFY_SSL", default=False)


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read-only probe of a UniFi console.")
    parser.add_argument("--json", action="store_true", help="print the probe report as JSON")
    parser.add_argument("--capture", action="store_true", help="print a sanitised recording")
    parser.add_argument("--console", default="", help="your console model, for example UDM-SE")
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="TEXT",
        help="keep this field name or value in the recording; repeat as needed",
    )
    return parser.parse_args(argv)


def _explain_unknown(unknown: set[tuple[str, str]]) -> None:
    """Tell the contributor, on their own terminal, what was left out and why."""
    print(
        "Recording written. Read the whole file before you share it.",
        file=sys.stderr,
    )
    if not unknown:
        return
    print(
        "This text is not in mcp-unifi, so it was replaced in the file. Do not paste this "
        "list anywhere. If an entry is a UniFi field name, model or setting and not yours, "
        "run again with --allow TEXT. For one that is not shown, find the text in your "
        "console first:",
        file=sys.stderr,
    )
    for kind, text in sorted(unknown):
        print(f"  {kind}: {repr(text[:80]) if text else '(not shown)'}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = _parse(argv)
    site = os.environ.get("UNIFI_SITE", "default").strip() or "default"
    try:
        if args.capture and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 -]{1,30}", args.console):
            raise ProbeError("--capture needs --console MODEL, for example --console UDM-SE")
        host = os.environ.get("UNIFI_HOST", "").strip()
        if not host:
            raise ProbeError("set UNIFI_HOST")
        port = os.environ.get("UNIFI_PORT", "443").strip() or "443"
        base = f"https://{host}:{port}/proxy/network"
        key = _api_key()
        headers = {"X-API-Key": key, "Accept": "application/json"}
        with httpx.Client(verify=_tls_verify(), timeout=20, headers=headers) as client:
            report = probe(client, base, site)
            if args.capture and not report["controls"]["passed"]:
                # The report names the site's networks and stdout is the file to share.
                print(
                    "capture refused, nothing was written: a control check failed. Run again "
                    "without --capture to see which. That report holds your network names.",
                    file=sys.stderr,
                )
                return EXIT_CONTROL_FAILED
            if args.capture:
                recording, unknown = capture(
                    client,
                    base,
                    site,
                    console=args.console,
                    allow=frozenset(args.allow),
                    api_key=key,
                )
                print(json.dumps(recording, indent=2))
                _explain_unknown(unknown)
                return EXIT_OK
    except ProbeError as exc:
        message = str(exc)
        if args.capture:  # a contributor may paste this into an issue
            message = message.replace(repr(site), "the UNIFI_SITE value")
        print(f"probe could not run: {message}", file=sys.stderr)
        return EXIT_CONFIG
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as exc:
        # The text of these errors can hold the API key, the host or a file path.
        print(
            f"probe could not run: {type(exc).__name__}. Check UNIFI_HOST, UNIFI_PORT, the "
            "certificate settings, and that the API key is one line and its file is readable.",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    except NotCleanError as exc:
        print(f"capture refused, nothing was written: {exc}", file=sys.stderr)
        return EXIT_NOT_CLEAN
    print(json.dumps(report, indent=2) if args.json else render(report))
    return EXIT_OK if report["controls"]["passed"] else EXIT_CONTROL_FAILED


if __name__ == "__main__":
    sys.exit(main())
