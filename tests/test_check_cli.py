"""``mcp-unifi-check``: does the configured gateway answer, and if not, why.

``/health`` never contacts the gateway, so a wrong key used to look healthy
until the first tool call. Each test pins the line that names the fault, the
exit code, and that no key is printed.
"""

from __future__ import annotations

import ssl
from pathlib import Path

import httpx
import pytest
import respx

from mcp_unifi.cli import check
from tests.test_tls_pinning import _mint

KEY = "k3y-canary-0123456789"
BASE = "https://192.0.2.1:443"
SYSINFO = f"{BASE}/proxy/network/api/s/default/stat/sysinfo"


@pytest.fixture(autouse=True)
def gateway_env(clean_unifi_env: None, monkeypatch: pytest.MonkeyPatch, tmp_path: object) -> None:
    monkeypatch.chdir(str(tmp_path))
    monkeypatch.delenv("MCP_UNIFI_MODULES_ENABLED", raising=False)
    monkeypatch.setenv("STUB_MODE", "false")
    monkeypatch.setenv("UNIFI_HOST", "192.0.2.1")
    monkeypatch.setenv("UNIFI_API_KEY", KEY)


def _sysinfo(version: object = "10.6.101") -> httpx.Response:
    return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"version": version}]})


def _run(capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = check.main([])
    captured = capsys.readouterr()
    assert KEY not in captured.out + captured.err
    return code, captured.out


@respx.mock
def test_a_working_gateway_passes_with_gets_only(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_UNIFI_READONLY", "true")
    respx.get(SYSINFO).mock(return_value=_sysinfo())
    code, out = _run(capsys)
    assert code == 0
    assert "OK    API key: accepted for site 'default'" in out
    assert "OK    Network version: 10.6.101" in out
    assert "OK    read-only: on" in out
    assert {call.request.method for call in respx.calls} == {"GET"}


@pytest.mark.parametrize("status", [401, 403])
@respx.mock
def test_a_refused_key_is_named_as_the_key(status: int, capsys: pytest.CaptureFixture[str]) -> None:
    respx.get(SYSINFO).mock(return_value=httpx.Response(status, json={"error": {"code": status}}))
    code, out = _run(capsys)
    assert code == 1
    assert f"FAIL  API key: the gateway refused it (HTTP {status})" in out
    assert "set UNIFI_API_KEY" in out


@respx.mock
def test_an_unknown_site_is_not_blamed_on_the_key(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("UNIFI_SITE", "Home")
    respx.get(SYSINFO.replace("/default/", "/Home/")).mock(
        return_value=httpx.Response(
            401, json={"meta": {"rc": "error", "msg": "api.err.NoSiteContext"}}
        )
    )
    code, out = _run(capsys)
    assert code == 1
    assert "FAIL  site:" in out
    assert "API key" not in out


@respx.mock
def test_no_answer_points_at_the_address(capsys: pytest.CaptureFixture[str]) -> None:
    respx.get(SYSINFO).mock(side_effect=httpx.ConnectError("refused"))
    code, out = _run(capsys)
    assert code == 1
    assert "FAIL  reachable: no answer on port 443" in out
    assert "check UNIFI_HOST and UNIFI_PORT" in out


@respx.mock
def test_an_untrusted_certificate_is_a_tls_failure_not_an_unreachable_host(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("UNIFI_VERIFY_SSL", "true")
    error = httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate")
    error.__cause__ = ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED")
    respx.get(SYSINFO).mock(side_effect=error)
    code, out = _run(capsys)
    assert code == 1
    assert "FAIL  TLS: the certificate is not trusted" in out
    assert "mcp-unifi-pin-cert" in out
    assert "FAIL  reachable" not in out


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(200, text="<html>router login</html>"),
        httpx.Response(200, json={"hello": "world"}),
        httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"version": "\x1b[2J evil"}]}),
        httpx.Response(404, json={}),
    ],
)
@respx.mock
def test_something_that_is_not_a_console_never_passes(
    answer: httpx.Response, capsys: pytest.CaptureFixture[str]
) -> None:
    respx.get(SYSINFO).mock(return_value=answer)
    code, out = _run(capsys)
    assert code == 1
    assert "FAIL  Network application:" in out
    assert "\x1b" not in out
    assert "OK    API key" not in out


@respx.mock
def test_an_old_network_version_warns(capsys: pytest.CaptureFixture[str]) -> None:
    respx.get(SYSINFO).mock(return_value=_sysinfo("8.6.9"))
    code, out = _run(capsys)
    assert code == 0
    assert "WARN  Network version: 8.6.9 is older than 9.x" in out


@respx.mock
def test_stub_mode_fails_but_the_configured_gateway_is_still_checked(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("STUB_MODE")
    respx.get(SYSINFO).mock(return_value=_sysinfo())
    code, out = _run(capsys)
    assert code == 1
    assert "FAIL  stub mode: on" in out
    assert "OK    API key" in out


def test_stub_mode_with_no_gateway_says_there_is_nothing_to_check(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("STUB_MODE", "UNIFI_HOST", "UNIFI_API_KEY"):
        monkeypatch.delenv(name)
    code, out = _run(capsys)
    assert code == 1
    assert "FAIL  gateway: none configured" in out


@respx.mock
def test_enabled_modules_are_checked_too(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect,access")
    monkeypatch.setenv("UNIFI_ACCESS_HOST", "192.0.2.2")
    monkeypatch.setenv("UNIFI_ACCESS_API_KEY", "access-canary")
    respx.get(SYSINFO).mock(return_value=_sysinfo())
    respx.get(f"{BASE}/proxy/protect/api/cameras").mock(return_value=httpx.Response(200, json=[]))
    respx.get("https://192.0.2.2:12445/proxy/access/api/v2/system/info").mock(
        return_value=httpx.Response(401)
    )
    code, out = _run(capsys)
    assert code == 1
    assert "OK    Protect: answers" in out
    assert "FAIL  Access:" in out
    assert "access-canary" not in out


@respx.mock
def test_an_unknown_module_fails(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "networks")
    respx.get(SYSINFO).mock(return_value=_sysinfo())
    code, out = _run(capsys)
    assert code == 1
    assert "FAIL  modules: 1 unknown" in out


def test_a_port_in_the_host_is_explained_and_not_dialled(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("UNIFI_HOST", "192.0.2.1:8443")
    code, out = _run(capsys)
    assert code == 1
    assert "contains a port; move it to the port setting" in out
    assert "FAIL  reachable: not tried" in out


def test_settings_that_do_not_load_exit_1(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("UNIFI_API_KEY")
    code, out = _run(capsys)
    assert code == 1
    assert "UNIFI_HOST is set but there is no API key" in out


@respx.mock
def test_every_controller_is_checked_and_labelled(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    with open("controllers.yaml", "w", encoding="utf-8") as fh:
        fh.write(
            f"- {{name: home, host: 192.0.2.1, api_key: {KEY}}}\n"
            f"- {{name: office, host: 192.0.2.9, api_key: {KEY}}}\n"
        )
    monkeypatch.setenv("MCP_UNIFI_CONTROLLERS_FILE", "controllers.yaml")
    respx.get(SYSINFO).mock(return_value=_sysinfo())
    respx.get(SYSINFO.replace("192.0.2.1", "192.0.2.9")).mock(return_value=httpx.Response(401))
    code, out = _run(capsys)
    assert code == 1
    assert "OK    [home] API key" in out
    assert "FAIL  [office] API key" in out


@pytest.mark.parametrize("break_", ["\n", "\u2013"])
def test_a_key_that_cannot_be_sent_is_not_printed_when_stub_mode_is_on(
    break_: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Loading does not refuse such a key in stub mode, and the check sends it."""
    monkeypatch.delenv("STUB_MODE")
    monkeypatch.setenv("UNIFI_API_KEY", f"{KEY}{break_}{KEY}")
    code, out = _run(capsys)
    assert code == 1
    assert "controller 'default' api_key (UNIFI_API_KEY) contains a line break" in out
    assert "FAIL  API key: not tried" in out


@respx.mock
def test_gateway_text_cannot_echo_the_key_or_drive_the_terminal(
    capsys: pytest.CaptureFixture[str],
) -> None:
    respx.get(SYSINFO).mock(
        return_value=httpx.Response(
            404, json={"meta": {"rc": "error", "msg": f"no route \x1b[2J\x9b {KEY}"}}
        )
    )
    code, out = _run(capsys)
    assert code == 1
    assert "no route" in out, "the gateway's text is no longer shown, so this proves nothing"
    assert "[REDACTED]" in out
    assert all(ch.isprintable() or ch == "\n" for ch in out)


@pytest.mark.parametrize(
    ("bad", "check_"),
    [
        (f"api_key: {KEY}, host: 256.1.1.1", "reachable"),
        (f'api_key: {KEY}, host: 192.0.2.1, site: "a\\tb"', "reachable"),
        (f'api_key: "{KEY}\\n{KEY}", host: 192.0.2.1', "API key"),
    ],
    ids=["host", "site", "key"],
)
@respx.mock
def test_a_controller_that_cannot_be_tried_does_not_hide_the_next(
    bad: str,
    check_: str,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = tmp_path / "controllers.yaml"
    path.write_text(
        f"- {{name: typo, {bad}}}\n- {{name: office, host: 192.0.2.9, api_key: {KEY}}}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("MCP_UNIFI_CONTROLLERS_FILE", str(path))
    respx.get(SYSINFO.replace("192.0.2.1", "192.0.2.9")).mock(return_value=_sysinfo())
    code, out = _run(capsys)
    assert code == 1
    assert f"FAIL  [typo] {check_}: not tried" in out
    assert "OK    [office] API key" in out


@respx.mock
def test_a_pinned_certificate_is_reported_as_pinned(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pin = tmp_path / "console.pem"
    pin.write_bytes(_mint()[0])
    monkeypatch.setenv("UNIFI_PINNED_CERT", str(pin))
    respx.get(SYSINFO).mock(return_value=_sysinfo())
    code, out = _run(capsys)
    assert code == 0
    assert "OK    TLS: the gateway presented the pinned certificate" in out


def test_each_settings_error_has_its_own_line_and_a_value_cannot_add_one(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "controllers.yaml"
    path.write_text(
        f'- {{name: "a\\nOK    API key\\e[2J", host: 192.0.2.1, api_key: {KEY}, port: 0}}\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("MCP_UNIFI_CONTROLLERS_FILE", str(path))
    monkeypatch.setenv("MCP_PORT", "0")
    code, out = _run(capsys)
    assert code == 1
    assert out.splitlines()[0] == "FAIL  settings: 1 configuration error(s):"
    assert "\n      mcp_port: " in out
    assert "\\n" not in out

    monkeypatch.delenv("MCP_PORT")
    code, out = _run(capsys)
    assert code == 1
    assert len(out.splitlines()) == 2, out
    assert "a\\nOK    API key\\x1b[2J" in out
