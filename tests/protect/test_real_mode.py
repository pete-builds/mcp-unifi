"""Real-mode tests for the Protect client and tool error paths.

Mirrors the respx-mocked tests in ``tests/network/`` — we point a
:class:`ProtectClient` at a fake host and assert on the mocked HTTP responses,
so the client's request-building, retry, and error-translation code is
exercised end-to-end.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
from collections.abc import AsyncIterator, Iterator

import anyio
import httpx
import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients.protect import ProtectClient
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.config import ControllerConfig, Settings
from mcp_unifi.redaction import REDACTED_OUTPUT
from mcp_unifi.server import build_server
from tests.protect.conftest import _call

PROTECT_BASE = "https://gateway.test:443/proxy/protect/api"
PROTECT_INTEGRATION_BASE = "https://gateway.test:443/proxy/protect/integration/v1"


@respx.mock
async def test_integration_api_key_cameras_and_snapshot() -> None:
    """OS 5.x API keys use the Integration API's camera read surface."""
    client = ProtectClient(host="gateway.test", api_key="test-key", api_mode="integration")
    cameras = respx.get(f"{PROTECT_INTEGRATION_BASE}/cameras").mock(
        return_value=httpx.Response(200, json=[{"id": "camera-1", "name": "Front"}])
    )
    camera = respx.get(f"{PROTECT_INTEGRATION_BASE}/cameras/camera-1").mock(
        return_value=httpx.Response(200, json={"id": "camera-1", "name": "Front"})
    )
    snapshot = respx.get(f"{PROTECT_INTEGRATION_BASE}/cameras/camera-1/snapshot").mock(
        return_value=httpx.Response(200, content=b"\xff\xd8\xff\xd9")
    )
    try:
        assert (await client.list_cameras())[0]["id"] == "camera-1"
        assert (await client.get_camera("camera-1"))["name"] == "Front"
        assert await client.get_snapshot("camera-1") == b"\xff\xd8\xff\xd9"
        assert cameras.called and camera.called and snapshot.called
        assert cameras.calls[0].request.headers["X-API-Key"] == "test-key"
    finally:
        await client.aclose()


async def test_integration_api_reports_unsupported_event_endpoints() -> None:
    client = ProtectClient(host="gateway.test", api_key="test-key", api_mode="integration")
    try:
        with pytest.raises(UniFiError, match="unavailable on the Integration API"):
            await client.list_events(["motion"], 0, 1, 10)
        with pytest.raises(UniFiError, match="unavailable on the Integration API"):
            await client.list_recordings("camera-1", 0, 1)
        with pytest.raises(UniFiError, match="unavailable on the Integration API"):
            await client.get_event_thumbnail("event-1")
    finally:
        await client.aclose()


@pytest.fixture
def real_protect_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[Settings]:
    """Real-mode settings pointing at a fake gateway for respx mocking."""
    for var in (
        "STUB_MODE",
        "UNIFI_HOST",
        "UNIFI_API_KEY",
        "UNIFI_PORT",
        "UNIFI_SITE",
        "UNIFI_VERIFY_SSL",
        "MCP_TRANSPORT",
        "MCP_HOST",
        "MCP_PORT",
        "LOG_LEVEL",
        "LOG_FORMAT",
        "MCP_UNIFI_CONTROLLERS_FILE",
        "MCP_UNIFI_AUTH_TOKENS",
        "MCP_UNIFI_AUTH_REQUIRED",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "protect")
    yield Settings(
        stub_mode=False,
        log_format="text",
        auth_required=False,
        controllers=[
            ControllerConfig(
                name="default",
                host="gateway.test",
                api_key="test-api-key-real",
                port=443,
            )
        ],
    )


@pytest.fixture
async def real_protect_server(
    real_protect_settings: Settings,
) -> AsyncIterator[FastMCP]:
    client = ProtectClient(host="gateway.test", api_key="test-api-key-real", port=443)
    server = build_server(real_protect_settings, protect=client)
    yield server
    await client.aclose()


# ---------------------------------------------------------------------------
# Real-mode happy paths exercising ProtectClient request-building
# ---------------------------------------------------------------------------


@respx.mock
async def test_real_list_cameras(real_protect_server: FastMCP) -> None:
    route = respx.get(f"{PROTECT_BASE}/cameras").mock(
        return_value=httpx.Response(
            200,
            json=[{"id": "c1", "name": "Front", "isDoorbell": True}],
        )
    )
    result = await _call(real_protect_server, "list_cameras")
    assert route.called
    assert isinstance(result, list)
    assert result[0]["id"] == "c1"


@respx.mock
async def test_real_get_camera(real_protect_server: FastMCP) -> None:
    respx.get(f"{PROTECT_BASE}/cameras/c1").mock(
        return_value=httpx.Response(200, json={"id": "c1", "name": "Front"})
    )
    result = await _call(real_protect_server, "get_camera", {"camera_id": "c1"})
    assert result["id"] == "c1"


@respx.mock
async def test_real_get_camera_not_found(real_protect_server: FastMCP) -> None:
    """Empty dict response should surface as a 'not found' error."""
    respx.get(f"{PROTECT_BASE}/cameras/missing").mock(return_value=httpx.Response(200, json={}))
    result = await _call(real_protect_server, "get_camera", {"camera_id": "missing"})
    assert "error" in result
    assert "not found" in result["error"]


@respx.mock
async def test_real_list_cameras_500(real_protect_server: FastMCP) -> None:
    respx.get(f"{PROTECT_BASE}/cameras").mock(return_value=httpx.Response(500, text="boom"))
    result = await _call(real_protect_server, "list_cameras")
    assert "error" in result
    assert result["stub_mode"] is False


@respx.mock
async def test_real_list_motion_events_500(real_protect_server: FastMCP) -> None:
    respx.get(host="gateway.test", path__regex=r"^/proxy/protect/api/events.*").mock(
        return_value=httpx.Response(500, text="boom")
    )
    result = await _call(real_protect_server, "list_motion_events")
    assert "error" in result


@respx.mock
async def test_real_list_smart_detections_500(real_protect_server: FastMCP) -> None:
    respx.get(host="gateway.test", path__regex=r"^/proxy/protect/api/events.*").mock(
        return_value=httpx.Response(500, text="boom")
    )
    result = await _call(real_protect_server, "list_smart_detections", {"detection_type": "person"})
    assert "error" in result


@respx.mock
async def test_real_list_recordings_happy(real_protect_server: FastMCP) -> None:
    respx.get(host="gateway.test", path__regex=r"^/proxy/protect/api/recordings.*").mock(
        return_value=httpx.Response(200, json=[{"id": "r1", "camera": "c1", "start": 1, "end": 2}])
    )
    result = await _call(real_protect_server, "list_recordings", {"camera_id": "c1"})
    assert isinstance(result, list)
    assert result[0]["id"] == "r1"


@respx.mock
async def test_real_list_recordings_500(real_protect_server: FastMCP) -> None:
    respx.get(host="gateway.test", path__regex=r"^/proxy/protect/api/recordings.*").mock(
        return_value=httpx.Response(500, text="boom")
    )
    result = await _call(real_protect_server, "list_recordings", {"camera_id": "c1"})
    assert "error" in result


@respx.mock
async def test_real_get_snapshot_returns_bytes(real_protect_server: FastMCP) -> None:
    jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\xff\xd9"
    respx.get(f"{PROTECT_BASE}/cameras/c1/snapshot").mock(
        return_value=httpx.Response(200, content=jpeg)
    )
    result = await _call(real_protect_server, "get_snapshot", {"camera_id": "c1"})
    assert result["format"] == "jpeg"
    assert base64.b64decode(result["data"]) == jpeg


@respx.mock
async def test_real_get_snapshot_500(real_protect_server: FastMCP) -> None:
    respx.get(f"{PROTECT_BASE}/cameras/c1/snapshot").mock(
        return_value=httpx.Response(500, text="boom")
    )
    result = await _call(real_protect_server, "get_snapshot", {"camera_id": "c1"})
    assert "error" in result


@respx.mock
async def test_real_get_event_thumbnail(real_protect_server: FastMCP) -> None:
    jpeg = b"\xff\xd8\xff\xd9"
    respx.get(f"{PROTECT_BASE}/events/e1/thumbnail").mock(
        return_value=httpx.Response(200, content=jpeg)
    )
    result = await _call(real_protect_server, "get_event_thumbnail", {"event_id": "e1"})
    assert base64.b64decode(result["data"]) == jpeg


@respx.mock
async def test_real_get_event_thumbnail_500(real_protect_server: FastMCP) -> None:
    respx.get(f"{PROTECT_BASE}/events/e1/thumbnail").mock(
        return_value=httpx.Response(500, text="boom")
    )
    result = await _call(real_protect_server, "get_event_thumbnail", {"event_id": "e1"})
    assert "error" in result


@respx.mock
async def test_real_set_recording_mode(real_protect_server: FastMCP) -> None:
    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(
        return_value=httpx.Response(200, json={"id": "c1", "recordingSettings": {"mode": "always"}})
    )
    result = await _call(
        real_protect_server,
        "set_camera_recording_mode",
        {"camera_id": "c1", "mode": "always"},
    )
    assert result["recordingSettings"]["mode"] == "always"


@respx.mock
async def test_real_set_recording_mode_500(real_protect_server: FastMCP) -> None:
    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(500, text="boom"))
    result = await _call(
        real_protect_server,
        "set_camera_recording_mode",
        {"camera_id": "c1", "mode": "always"},
    )
    assert "error" in result


@respx.mock
async def test_real_set_privacy_mode(real_protect_server: FastMCP) -> None:
    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(
        return_value=httpx.Response(200, json={"id": "c1", "privacyMask": {"enabled": True}})
    )
    result = await _call(
        real_protect_server,
        "set_camera_privacy_mode",
        {"camera_id": "c1", "enabled": True},
    )
    assert result["privacyMask"]["enabled"] is True


@respx.mock
async def test_real_set_motion_sensitivity(real_protect_server: FastMCP) -> None:
    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(
        return_value=httpx.Response(200, json={"id": "c1", "motionSettings": {"sensitivity": 75}})
    )
    result = await _call(
        real_protect_server,
        "set_motion_sensitivity",
        {"camera_id": "c1", "sensitivity": 75},
    )
    assert result["motionSettings"]["sensitivity"] == 75


@respx.mock
async def test_real_get_camera_500(real_protect_server: FastMCP) -> None:
    respx.get(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(500, text="boom"))
    result = await _call(real_protect_server, "get_camera", {"camera_id": "c1"})
    assert "error" in result


@respx.mock
async def test_real_set_privacy_mode_500(real_protect_server: FastMCP) -> None:
    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(500, text="boom"))
    result = await _call(
        real_protect_server,
        "set_camera_privacy_mode",
        {"camera_id": "c1", "enabled": True},
    )
    assert "error" in result


@respx.mock
async def test_real_set_motion_sensitivity_500(
    real_protect_server: FastMCP,
) -> None:
    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(500, text="boom"))
    result = await _call(
        real_protect_server,
        "set_motion_sensitivity",
        {"camera_id": "c1", "sensitivity": 60},
    )
    assert "error" in result


@respx.mock
async def test_real_set_recording_mode_not_found(
    real_protect_server: FastMCP,
) -> None:
    """No record from the write or from the read after it is "not found"."""
    respx.patch(f"{PROTECT_BASE}/cameras/missing").mock(return_value=httpx.Response(200, json={}))
    respx.get(f"{PROTECT_BASE}/cameras/missing").mock(return_value=httpx.Response(200, json={}))
    result = await _call(
        real_protect_server,
        "set_camera_recording_mode",
        {"camera_id": "missing", "mode": "always"},
    )
    assert "error" in result
    assert "not found" in result["error"]


@respx.mock
async def test_real_list_doorbell_messages_500(real_protect_server: FastMCP) -> None:
    respx.get(f"{PROTECT_BASE}/cameras").mock(return_value=httpx.Response(500, text="boom"))
    result = await _call(real_protect_server, "list_doorbell_messages")
    assert "error" in result


# ---------------------------------------------------------------------------
# ProtectClient direct tests (transport + retry shape)
# ---------------------------------------------------------------------------


@respx.mock
async def test_client_retries_on_connect_error() -> None:
    """One ConnectError gets retried; the second attempt succeeds."""
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        # respx side_effect runs in order: first raises, second returns 200.
        route = respx.get(f"{PROTECT_BASE}/cameras").mock(
            side_effect=[
                httpx.ConnectError("simulated"),
                httpx.Response(200, json=[{"id": "c1"}]),
            ]
        )
        result = await client.list_cameras()
        assert route.call_count == 2
        assert result[0]["id"] == "c1"
    finally:
        await client.aclose()


@respx.mock
async def test_client_raises_after_two_connect_errors() -> None:
    """Both attempts fail => UniFiError surfaces to the caller."""
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.get(f"{PROTECT_BASE}/cameras").mock(
            side_effect=[
                httpx.ConnectError("first"),
                httpx.ConnectError("second"),
            ]
        )
        with pytest.raises(UniFiError):
            await client.list_cameras()
    finally:
        await client.aclose()


@respx.mock
async def test_client_handles_empty_body() -> None:
    """A 204-style empty body yields None, normalised to []/{} by list/get."""
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.get(f"{PROTECT_BASE}/cameras").mock(return_value=httpx.Response(204, content=b""))
        assert await client.list_cameras() == []
    finally:
        await client.aclose()


@respx.mock
async def test_client_http_error_wraps_uniferror() -> None:
    """Non-ConnectError httpx errors get wrapped into UniFiError."""
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.get(f"{PROTECT_BASE}/cameras").mock(side_effect=httpx.TimeoutException("slow"))
        with pytest.raises(UniFiError):
            await client.list_cameras()
    finally:
        await client.aclose()


@respx.mock
async def test_client_list_events_builds_query_string() -> None:
    """list_events should emit types[]=, start=, end=, limit= in the URL."""
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        captured: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            return httpx.Response(200, json=[])

        respx.get(host="gateway.test", path__regex=r"^/proxy/protect/api/events.*").mock(
            side_effect=handler
        )
        await client.list_events(["motion", "smartDetectZone"], 1000, 2000, 5)
        url = captured["url"]
        assert "types[]=motion" in url
        assert "types[]=smartDetectZone" in url
        assert "start=1000" in url
        assert "end=2000" in url
        assert "limit=5" in url
    finally:
        await client.aclose()


@respx.mock
async def test_client_get_snapshot_returns_bytes() -> None:
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.get(f"{PROTECT_BASE}/cameras/c1/snapshot").mock(
            return_value=httpx.Response(200, content=b"\x00\x01")
        )
        result = await client.get_snapshot("c1")
        assert result == b"\x00\x01"
    finally:
        await client.aclose()


@respx.mock
async def test_client_get_snapshot_retries_on_connect_error() -> None:
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.get(f"{PROTECT_BASE}/cameras/c1/snapshot").mock(
            side_effect=[
                httpx.ConnectError("simulated"),
                httpx.Response(200, content=b"\x00\x01"),
            ]
        )
        assert await client.get_snapshot("c1") == b"\x00\x01"
    finally:
        await client.aclose()


@respx.mock
async def test_client_get_snapshot_raises_after_two_failures() -> None:
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.get(f"{PROTECT_BASE}/cameras/c1/snapshot").mock(
            side_effect=[
                httpx.ConnectError("first"),
                httpx.ConnectError("second"),
            ]
        )
        with pytest.raises(UniFiError):
            await client.get_snapshot("c1")
    finally:
        await client.aclose()


@respx.mock
async def test_client_get_snapshot_http_error_wraps() -> None:
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.get(f"{PROTECT_BASE}/cameras/c1/snapshot").mock(
            side_effect=httpx.TimeoutException("slow")
        )
        with pytest.raises(UniFiError):
            await client.get_snapshot("c1")
    finally:
        await client.aclose()


@respx.mock
async def test_client_update_camera_patch() -> None:
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(
            return_value=httpx.Response(200, json={"id": "c1", "name": "Updated"})
        )
        out = await client.update_camera("c1", {"name": "Updated"})
        assert out["name"] == "Updated"
    finally:
        await client.aclose()


@respx.mock
async def test_client_get_camera_normalises_list_response() -> None:
    """Some Protect endpoints occasionally return a 1-item list instead of a dict."""
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.get(f"{PROTECT_BASE}/cameras/c1").mock(
            return_value=httpx.Response(200, json=[{"id": "c1"}])
        )
        out = await client.get_camera("c1")
        assert out == {"id": "c1"}
    finally:
        await client.aclose()


@respx.mock
async def test_client_get_camera_handles_scalar_response() -> None:
    """An unexpected scalar coerces to {}, not a raise."""
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        respx.get(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(200, json=42))
        out = await client.get_camera("c1")
        assert out == {}
    finally:
        await client.aclose()


@respx.mock
async def test_client_list_recordings_query_string() -> None:
    client = ProtectClient(host="gateway.test", api_key="k", port=443)
    try:
        captured: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            return httpx.Response(200, json=[])

        respx.get(host="gateway.test", path__regex=r"^/proxy/protect/api/recordings.*").mock(
            side_effect=handler
        )
        await client.list_recordings("c1", 1000, 2000)
        url = captured["url"]
        assert "camera=c1" in url
        assert "start=1000" in url
        assert "end=2000" in url
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# Identifier hardening: ids are single path segments, and reads are redacted
# ---------------------------------------------------------------------------

NETWORK_WLANCONF = "https://gateway.test:443/proxy/network/api/s/default/rest/wlanconf"


@respx.mock
async def test_real_get_camera_rejects_path_traversal(real_protect_server: FastMCP) -> None:
    """A camera id carrying ``../`` must never leave the Protect API surface.

    Before the fix, httpx collapsed the dot segments and the request landed on
    the Network app's ``wlanconf`` route with the shared API key, handing a
    Protect-scoped caller every WPA passphrase. The Network route is mocked
    here so a regression is caught by ``route.called`` and not by a
    ``respx`` "no mock" error that would look like a different bug.
    """
    network_route = respx.get(NETWORK_WLANCONF).mock(
        return_value=httpx.Response(
            200,
            json={"meta": {"rc": "ok"}, "data": [{"_id": "w1", "x_passphrase": "hunter2hunter2"}]},
        )
    )
    evil = "../../../network/api/s/default/rest/wlanconf"
    result = await _call(real_protect_server, "get_camera", {"camera_id": evil})
    assert "error" in result
    assert "camera_id" in result["error"]
    assert not network_route.called
    assert "hunter2" not in json.dumps(result)


@respx.mock
async def test_real_get_snapshot_rejects_path_traversal(real_protect_server: FastMCP) -> None:
    """The binary path has the same shape and must fail the same way.

    Three ``../`` segments, not two: the client base is
    ``/proxy/protect/api`` and the route adds ``/cameras/<id>/snapshot``, so
    two levels only reach ``/proxy/protect/network/...`` and never leave the
    Protect app. With two, the mocked Network route below can never be hit
    and ``escaped.called`` proves nothing.
    """
    escaped = respx.get(url__regex=r".*/proxy/network/.*").mock(
        return_value=httpx.Response(200, content=b"\xff\xd8secret")
    )
    result = await _call(
        real_protect_server, "get_snapshot", {"camera_id": "../../../network/api/s/default/self"}
    )
    assert "error" in result
    assert not escaped.called


@respx.mock
async def test_real_list_events_rejects_unsafe_event_type() -> None:
    """An event type is interpolated into the query string, so ``&`` inside
    one would smuggle extra parameters. Both tools pass literals today; this
    pins the client-level check so a future tool that forwards a caller value
    cannot reopen it. The route is mocked so a regression shows up as
    ``called`` rather than as a respx "no mock" error.
    """
    route = respx.get(host="gateway.test", path__regex=r"^/proxy/protect/api/events.*").mock(
        return_value=httpx.Response(200, json=[])
    )
    client = ProtectClient(host="gateway.test", api_key="test-api-key-real", port=443)
    try:
        with pytest.raises(UniFiError, match="event_type"):
            await client.list_events(["motion&limit=100000"], 0, 1, 10)
        assert not route.called
        # The legitimate spellings still go out unchanged.
        await client.list_events(["motion", "smartDetectZone"], 0, 1, 10)
        assert route.called
        assert "types[]=motion&types[]=smartDetectZone" in str(route.calls.last.request.url)
    finally:
        await client.aclose()


@respx.mock
async def test_real_get_camera_redacts_sensitive_keys(real_protect_server: FastMCP) -> None:
    """Protect records pass through the same redaction as Network records."""
    respx.get(f"{PROTECT_BASE}/cameras/c1").mock(
        return_value=httpx.Response(
            200, json={"id": "c1", "name": "Front", "password": "cam-admin-secret"}
        )
    )
    result = await _call(real_protect_server, "get_camera", {"camera_id": "c1"})
    assert result["id"] == "c1"
    assert result["password"] == REDACTED_OUTPUT
    assert "cam-admin-secret" not in json.dumps(result)


@respx.mock
async def test_real_list_cameras_redacts_sensitive_keys(real_protect_server: FastMCP) -> None:
    respx.get(f"{PROTECT_BASE}/cameras").mock(
        return_value=httpx.Response(200, json=[{"id": "c1", "authToken": "abc123secret"}])
    )
    result = await _call(real_protect_server, "list_cameras")
    assert result[0]["authToken"] == REDACTED_OUTPUT


@respx.mock
async def test_real_camera_firmware_reads_the_internal_record(
    real_protect_server: FastMCP,
) -> None:
    respx.get(f"{PROTECT_BASE}/cameras").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "id": "c1",
                    "name": "Front",
                    "firmwareVersion": "4.48.16",
                    "latestFirmwareVersion": "4.51.0",
                    "isUpdating": False,
                }
            ],
        )
    )
    result = await _call(real_protect_server, "list_camera_firmware")
    assert result["firmware_data"] == "internal_api"
    assert result["cameras"][0]["update_available"] is True


@respx.mock
async def test_camera_firmware_on_the_integration_api_says_unknown_not_none(
    real_protect_settings: Settings,
) -> None:
    """The Integration API carries no firmware fields: that is 'cannot see'."""
    client = ProtectClient(
        host="gateway.test", api_key="test-api-key-real", port=443, api_mode="integration"
    )
    server = build_server(real_protect_settings, protect=client)
    respx.get(f"{PROTECT_INTEGRATION_BASE}/cameras").mock(
        return_value=httpx.Response(200, json=[{"id": "c1", "name": "Front"}])
    )
    try:
        result = await _call(server, "list_camera_firmware")
    finally:
        await client.aclose()
    assert result["firmware_data"] == "unavailable"
    assert result["cameras"][0]["update_available"] is None
    assert "not available on the Protect Integration API" in result["summary"]
    assert "update waiting" not in result["summary"]


# ---------------------------------------------------------------------------
# A setting Protect did not confirm is never reported as applied
# ---------------------------------------------------------------------------


@respx.mock
async def test_real_privacy_mode_the_camera_does_not_show_is_an_error(
    real_protect_server: FastMCP,
) -> None:
    """Protect ignores a field it does not know and still answers 200."""
    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(
        return_value=httpx.Response(200, json={"id": "c1", "name": "Front"})
    )
    result = await _call(
        real_protect_server, "set_camera_privacy_mode", {"camera_id": "c1", "enabled": True}
    )
    assert "not confirmed" in result["error"]
    assert "privacyMask.enabled" in result["error"]


@respx.mock
async def test_real_update_with_an_empty_reply_is_read_back(real_protect_server: FastMCP) -> None:
    """A 200 with no body was reported as "camera not found"."""
    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(200))
    respx.get(f"{PROTECT_BASE}/cameras/c1").mock(
        return_value=httpx.Response(200, json={"id": "c1", "recordingSettings": {"mode": "never"}})
    )
    result = await _call(
        real_protect_server, "set_camera_recording_mode", {"camera_id": "c1", "mode": "never"}
    )
    assert result["recordingSettings"]["mode"] == "never"


@respx.mock
@pytest.mark.parametrize("failure", [httpx.Response(504), httpx.ReadTimeout("slow")])
async def test_real_provision_restores_a_step_that_may_have_landed(
    real_protect_server: FastMCP, failure: httpx.Response | Exception
) -> None:
    """A gateway timeout on the last step left the camera's new setting in place, unlisted."""
    camera: dict[str, object] = {"id": "c1", "motionSettings": {"sensitivity": 50}}
    respx.get(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(200, json=camera))
    calls = 0

    def patch(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        camera.update(json.loads(request.content))
        if calls == 1 and isinstance(failure, Exception):
            raise failure
        return failure if calls == 1 else httpx.Response(200, json=camera)  # type: ignore[return-value]

    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(side_effect=patch)
    result = await _call(
        real_protect_server, "provision_camera", {"camera_id": "c1", "sensitivity": 90}
    )
    assert "outcome is unknown" in result["error"]
    assert result["rolled_back"] == [{"sensitivity": "restored"}]
    assert camera["motionSettings"] == {"sensitivity": 50}


@respx.mock
async def test_an_unreadable_camera_after_an_empty_reply_is_an_unknown_outcome(
    real_protect_server: FastMCP,
) -> None:
    """The caller saw only "GET returned 403", which reads as "nothing changed"."""
    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(200))
    respx.get(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(403))
    result = await _call(
        real_protect_server, "set_camera_privacy_mode", {"camera_id": "c1", "enabled": True}
    )
    assert "The write was accepted" in result["error"]
    assert "returned 403" in result["error"]
    assert "The outcome is unknown" in result["error"]


RECORDING = {"mode": "motion", "retentionDurationMs": 86_400_000}


@pytest.mark.parametrize(
    ("args", "before", "expected"),
    [
        (
            {"privacy_enabled": True},
            {},
            {"privacy": "not_restored: privacyMask.enabled had no value before this call"},
        ),
        (
            {"sensitivity": 90},
            {"motionSettings": {"other": 1}},
            {
                "sensitivity": "not_restored: motionSettings.sensitivity had no value "
                "before this call"
            },
        ),
        (
            {"recording_mode": "always"},
            {},
            {"recording": "not_restored: recordingSettings.mode had no value before this call"},
        ),
        (
            {"recording_mode": "always", "retention_days": 9},
            {"recordingSettings": {"mode": "motion"}},
            {
                "recording": "not_restored: recordingSettings.retentionDurationMs had no value "
                "before this call; the rest was restored"
            },
        ),
        (
            {"recording_mode": "always", "retention_days": 9},
            {"recordingSettings": RECORDING},
            {"recording": "restored"},
        ),
    ],
)
@respx.mock
async def test_a_setting_the_camera_did_not_have_is_not_reported_as_restored(
    real_protect_server: FastMCP,
    args: dict[str, object],
    before: dict[str, dict[str, object]],
    expected: dict[str, str],
) -> None:
    """There is no old value to put back, so "restored" was false."""
    camera: dict[str, object] = {"id": "c1", **copy.deepcopy(before)}
    respx.get(f"{PROTECT_BASE}/cameras/c1").mock(
        side_effect=lambda request: httpx.Response(200, json=camera)
    )
    calls = 0

    def patch(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        for section, inner in json.loads(request.content).items():
            camera[section] = {**camera.get(section, {}), **inner}  # type: ignore[dict-item]
        return httpx.Response(504) if calls == 1 else httpx.Response(200, json=camera)

    respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(side_effect=patch)
    result = await _call(real_protect_server, "provision_camera", {"camera_id": "c1", **args})
    assert result["rolled_back"] == [expected]
    # Every value the camera did have is back.
    for section, inner in before.items():
        assert inner.items() <= camera[section].items()  # type: ignore[attr-defined]


@respx.mock
async def test_a_cancelled_provision_camera_still_applies_every_step(
    real_protect_server: FastMCP,
) -> None:
    camera: dict[str, object] = {"id": "c1"}
    respx.get(f"{PROTECT_BASE}/cameras/c1").mock(return_value=httpx.Response(200, json=camera))
    with anyio.CancelScope() as caller:

        async def patch(request: httpx.Request) -> httpx.Response:
            camera.update(json.loads(request.content))
            caller.cancel()
            await asyncio.sleep(0)  # where a pending cancellation is delivered
            return httpx.Response(200, json=camera)

        respx.patch(f"{PROTECT_BASE}/cameras/c1").mock(side_effect=patch)
        await _call(
            real_protect_server,
            "provision_camera",
            {
                "camera_id": "c1",
                "recording_mode": "always",
                "sensitivity": 90,
                "privacy_enabled": False,
            },
        )
    assert {"recordingSettings", "motionSettings", "privacyMask"} <= set(camera)
