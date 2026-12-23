"""Refuse browser requests from a web page's own host name (no-auth HTTP only).

A browser sends ``Origin`` on every POST. MCP clients that are not browsers
send none, so they are not affected, whatever name they reach the server by.
A page served from ``localhost`` or from an IP address is let through: a page
cannot be re-pointed at this server under such an origin. Any other origin must
be listed exactly (scheme, host and port) in ``FASTMCP_HTTP_ALLOWED_ORIGINS``.
``Host`` is deliberately not checked, so a reverse proxy or a container service
name keeps working.
"""

from __future__ import annotations

from ipaddress import ip_address
from urllib.parse import urlsplit

import fastmcp
from starlette.responses import Response
from starlette.types import ASGIApp, Receive, Scope, Send


def _origin_allowed(origin: str) -> bool:
    if origin in (fastmcp.settings.http_allowed_origins or []):
        return True
    try:
        host = urlsplit(origin).hostname
        if host is None:
            return False
        if host == "localhost":
            return True
        ip_address(host)
    except ValueError:
        return False
    return True


class BrowserOriginGuard:
    """ASGI middleware answering 403 to a request with an origin not allowed."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            origins = [v for k, v in scope["headers"] if k == b"origin"]
            if not all(_origin_allowed(v.decode("latin-1")) for v in origins):
                await Response("Forbidden Origin", status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)
