"""Startup errors quote no token text; a web page cannot use an unauthenticated server."""

from __future__ import annotations

import httpx
import pytest

from mcp_unifi.config import Settings
from mcp_unifi.server import build_server, http_middleware

TOKEN_A = "a1" * 32
TOKEN_B = "b2" * 32


@pytest.mark.parametrize(
    "tokens",
    [
        f"one:{TOKEN_A}\ntwo:{TOKEN_B}",
        f"{TOKEN_A}\n{TOKEN_B}",
        f"one:{TOKEN_A}:{TOKEN_B}",
        f"{TOKEN_B}:x,{TOKEN_B}:y",
        f"one:{TOKEN_B},one:{TOKEN_A}",
    ],
    ids=["lines", "bare-lines", "colon-in-token", "repeated-head", "repeated-name"],
)
def test_a_bad_token_list_is_refused_without_quoting_it(tokens: str) -> None:
    settings = Settings(stub_mode=True, auth_tokens=tokens)
    with pytest.raises(ValueError) as caught:
        _ = settings.auth_token_map
    assert TOKEN_A not in str(caught.value)
    assert TOKEN_B not in str(caught.value)


async def _post(settings: Settings, headers: dict[str, str]) -> int:
    app = build_server(settings).http_app(middleware=http_middleware(settings))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://unifi.lan") as client:
            response = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                headers={"accept": "application/json, text/event-stream", **headers},
            )
    return response.status_code


def _open_server() -> Settings:
    return Settings(stub_mode=True, mcp_transport="streamable-http", auth_required=False)


@pytest.mark.parametrize("origin", ["http://page.example.com", "null"])
async def test_without_auth_a_web_page_origin_is_refused(origin: str) -> None:
    assert await _post(_open_server(), {"origin": origin}) == 403


@pytest.mark.parametrize(
    "headers",
    [{}, {"origin": "http://localhost:6274"}, {"origin": "http://192.168.1.20:8080"}],
    ids=["no-origin", "localhost-page", "address-page"],
)
async def test_without_auth_other_callers_still_get_through(headers: dict[str, str]) -> None:
    assert await _post(_open_server(), headers) != 403


async def test_an_allowed_origin_gets_through(monkeypatch: pytest.MonkeyPatch) -> None:
    import fastmcp

    monkeypatch.setattr(fastmcp.settings, "http_allowed_origins", ["http://page.example.com"])
    assert await _post(_open_server(), {"origin": "http://page.example.com"}) != 403


def test_with_tokens_no_origin_check_is_added() -> None:
    settings = Settings(
        stub_mode=True, mcp_transport="streamable-http", auth_tokens=f"one:{TOKEN_A}"
    )
    assert http_middleware(settings) == []
