"""First-install mistakes: each is fixed, refused, or named, and none prints a secret.

Every case here was run against 0.36.1 first. The API key ones matter most: a
key pasted with a line break reached the HTTP library, whose error quoted the
whole key into the tool result the model reads.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import fastmcp
import httpx
import pytest
import respx
import yaml
from fastmcp import Client, FastMCP
from pydantic import SecretStr

from mcp_unifi import server
from mcp_unifi.config import (
    ConfigurationError,
    ControllerConfig,
    Settings,
    config_mistakes,
    host_problem,
    known_env_names,
    load_settings,
)

KEY = "k3y-canary-0123456789"


@pytest.fixture(autouse=True)
def real_mode_env(clean_unifi_env: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STUB_MODE", "false")
    monkeypatch.setenv("UNIFI_HOST", "192.0.2.1")
    monkeypatch.setenv("UNIFI_API_KEY", KEY)
    monkeypatch.delenv("MCP_UNIFI_MODULES_ENABLED", raising=False)


# ---------------------------------------------------------------------------
# Host
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pasted", ["https://192.0.2.1", "HTTPS://192.0.2.1/", "192.0.2.1/", " 192.0.2.1\n"]
)
def test_an_address_copied_from_the_browser_works(
    pasted: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("UNIFI_HOST", pasted)
    monkeypatch.setenv("UNIFI_ACCESS_HOST", pasted)
    (controller,) = load_settings().controllers
    assert controller.host == "192.0.2.1"
    assert controller.access_host == "192.0.2.1"


@pytest.mark.parametrize(
    ("host", "says"),
    [
        ("", "is empty"),
        ("http://192.0.2.1", "always dialled over HTTPS"),
        ("192.0.2.1:8443", "contains a port"),
        ("[2001:db8::1]:8443", "contains a port"),
        ("2001:db8::1", "without brackets"),
        ("192.0.2.1/network", "contains a path"),
        ("admin:hunter2@192.0.2.1", "contains '@'"),
        ("<your gateway>", "no host name has"),
    ],
)
def test_a_host_that_cannot_work_is_named_at_startup_and_still_boots(host: str, says: str) -> None:
    settings = Settings(
        stub_mode=False,
        controllers=[ControllerConfig(name="home", host=host, api_key=SecretStr(KEY))],
    )
    (line,) = config_mistakes(settings, env={})
    assert "controller 'home': host (UNIFI_HOST)" in line
    assert says in line
    assert "hunter2" not in line


@pytest.mark.parametrize("host", ["192.0.2.1", "unifi", "unifi.example.com", "[2001:db8::1]"])
def test_a_plain_address_is_not_questioned(host: str) -> None:
    assert host_problem(host) is None


# ---------------------------------------------------------------------------
# API key
# ---------------------------------------------------------------------------


def test_whitespace_around_a_pasted_key_is_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_API_KEY", f" {KEY}\n")
    (controller,) = load_settings().controllers
    assert controller.api_key.get_secret_value() == KEY


def test_whitespace_in_a_console_password_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_OS_PASSWORD", " pass phrase ")
    (controller,) = load_settings().controllers
    assert controller.os_password is not None
    assert controller.os_password.get_secret_value() == " pass phrase "


def _dummy(spec: dict[str, Any]) -> Any:
    """A value of the type an argument's schema asks for."""
    if spec.get("enum"):
        return spec["enum"][0]
    kinds = [spec, *spec.get("anyOf", [])]
    kind = next((k["type"] for k in kinds if "type" in k), "string")
    return {"integer": 1, "number": 1, "boolean": True, "array": [], "object": {}}.get(kind, "x")


@pytest.mark.parametrize("bad", [f"{KEY}\n{KEY}", f"{KEY}\r{KEY}", f"{KEY}\u2013"])
@pytest.mark.parametrize("others", [0, 1], ids=["only controller", "one of two"])
async def test_a_key_that_cannot_be_sent_is_set_aside_and_never_shown(
    bad: str,
    others: int,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The server starts with such a key today, so it must still start. Every
    tool is called: no answer and no log line may quote the key."""
    entries = [{"name": "typo", "host": "192.0.2.1", "api_key": bad, "access_api_key": bad}]
    entries += [{"name": "office", "host": "192.0.2.9", "api_key": KEY}] * others
    path = tmp_path / "controllers.yaml"
    path.write_text(yaml.safe_dump(entries), encoding="utf-8")
    monkeypatch.setenv("MCP_UNIFI_CONTROLLERS_FILE", str(path))
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect,access")
    monkeypatch.setenv("MCP_TRANSPORT", "stdio")
    caplog.set_level("DEBUG")
    refused = 0
    with respx.mock(assert_all_called=False) as router:
        router.route(host="192.0.2.1").mock(return_value=httpx.Response(401))
        office = router.get(host="192.0.2.9").mock(
            return_value=httpx.Response(200, json={"meta": {"rc": "ok"}, "data": []})
        )
        app = server.build_server(load_settings())
        async with Client(app) as client:
            for tool in await client.list_tools():
                schema = tool.input_schema
                arguments = {
                    name: _dummy(schema["properties"][name]) for name in schema.get("required", [])
                }
                if "controller" not in schema["properties"]:
                    continue
                result = await client.call_tool(
                    tool.name, {**arguments, "controller": "typo"}, raise_on_error=False
                )
                text = str(result)
                assert KEY not in text, tool.name
                refused += "controller 'typo' api_key (UNIFI_API_KEY) contains a line" in text
            assert refused > 90, "too few tools reached the refusal, so this proves little"
            if others:
                answer = await client.call_tool("list_networks", {"controller": "office"})
                assert not answer.is_error
                assert office.called
    assert "controller 'typo' api_key (UNIFI_API_KEY) contains a line break" in caplog.text
    assert KEY not in caplog.text


@pytest.mark.parametrize("source", ["env", "file"])
def test_a_blank_key_is_set_aside_with_a_warning(
    source: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The server starts with a key of only spaces today."""
    if source == "env":
        monkeypatch.setenv("UNIFI_API_KEY", "   ")
    else:
        path = tmp_path / "controllers.yaml"
        path.write_text("- {name: default, host: 192.0.2.1, api_key: '  '}\n", encoding="utf-8")
        monkeypatch.setenv("MCP_UNIFI_CONTROLLERS_FILE", str(path))
    (line,) = config_mistakes(load_settings(), env={})
    assert line.startswith("controller 'default' api_key (UNIFI_API_KEY) is blank.")


@pytest.mark.parametrize("hub", ["", "192.0.2.2"])
@pytest.mark.parametrize("bad", [f"{KEY}\n{KEY}", f"{KEY}\u2013"])
def test_an_access_key_that_cannot_be_sent_does_not_stop_the_network_tools(
    bad: str, hub: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The server runs without Access today, so this must not stop startup. The
    key is set aside, because an Access error would quote it."""
    monkeypatch.setenv("UNIFI_ACCESS_API_KEY", bad)
    monkeypatch.setenv("UNIFI_ACCESS_HOST", hub)
    settings = load_settings()
    assert settings.controllers[0].access_api_key is None
    (line,) = config_mistakes(settings, env={"MCP_UNIFI_MODULES_ENABLED": "network"})
    assert "access_api_key (UNIFI_ACCESS_API_KEY) contains a line break" in line
    assert KEY not in line


def test_a_key_that_cannot_be_sent_does_not_stop_stub_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STUB_MODE", "true")
    monkeypatch.setenv("UNIFI_API_KEY", f"{KEY}\n{KEY}")
    assert load_settings().stub_mode is True


@pytest.mark.parametrize(
    ("missing", "says"),
    [
        ("UNIFI_API_KEY", "UNIFI_HOST is set but there is no API key"),
        ("UNIFI_HOST", "An API key is set but UNIFI_HOST is not"),
    ],
)
def test_the_missing_half_is_named(
    missing: str, says: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(missing, "")
    with pytest.raises(ConfigurationError, match=says):
        load_settings()


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["UNIFI_API_KEY_FILE", "UNIFI_PINNED_CERT"])
def test_a_blank_file_setting_is_refused_as_empty(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refused, not read as unset: a blank pin must not mean an unpinned gateway."""
    monkeypatch.setenv(name, "")
    with pytest.raises(ConfigurationError, match="is set but empty"):
        load_settings()


@pytest.mark.parametrize(
    ("entry", "says"),
    [
        ("- just text\n", "entry 1 is not a set of"),
        (f"- {{name: a, host: h, api_key: {KEY}}}\n- {{name: b, host: h}}\n", r"entry 2 \('b'\)"),
    ],
)
def test_a_bad_controllers_entry_is_located(
    entry: str, says: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "controllers.yaml"
    path.write_text(entry, encoding="utf-8")
    monkeypatch.setenv("MCP_UNIFI_CONTROLLERS_FILE", str(path))
    with pytest.raises(ConfigurationError, match=says) as caught:
        load_settings()
    assert KEY not in str(caught.value)


def test_a_misspelled_controllers_field_is_named(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``pined_cert`` left the controller unpinned without a word."""
    path = tmp_path / "controllers.yaml"
    path.write_text(
        f"- {{name: home, host: 192.0.2.1, api_key: {KEY}, pined_cert: secret-path}}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("MCP_UNIFI_CONTROLLERS_FILE", str(path))
    (line,) = config_mistakes(load_settings(), env={})
    assert "'pined_cert'" in line
    assert "secret-path" not in line


@pytest.mark.parametrize("entry", [f"access_api_key:{KEY}", KEY, f'"{KEY} x"'])
def test_a_secret_read_as_a_field_name_is_not_quoted(
    entry: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``access_api_key:<key>`` with no space after the colon is one YAML name."""
    path = tmp_path / "controllers.yaml"
    path.write_text(f"- {{name: home, host: 192.0.2.1, api_key: ok, {entry}}}\n", encoding="utf-8")
    monkeypatch.setenv("MCP_UNIFI_CONTROLLERS_FILE", str(path))
    (line,) = config_mistakes(load_settings(), env={})
    assert KEY not in line
    assert ("needs a space after its colon" in line) is entry.startswith("access_api_key:")


# ---------------------------------------------------------------------------
# Variable names and modules
# ---------------------------------------------------------------------------


def test_a_misspelled_read_only_switch_is_named() -> None:
    (line,) = config_mistakes(Settings(), env={"MCP_UNIFI_READ_ONLY": "true"})
    assert "MCP_UNIFI_READ_ONLY is set" in line
    assert "Did you mean MCP_UNIFI_READONLY?" in line


@pytest.mark.parametrize(
    "name",
    [
        "MCP_UNIFI_SERVICE_HOST",
        "MCP_UNIFI_SERVICE_PORT",
        "MCP_UNIFI_PORT_3714_TCP_ADDR",
        "MCP_UNIFI_TOKEN",
        "UNIFI_USERNAME",
        "UNIFI_PASSWORD",
    ],
)
def test_names_other_software_sets_are_left_alone(name: str) -> None:
    assert config_mistakes(Settings(), env={name: "x"}) == []


def test_every_variable_named_in_the_source_is_known() -> None:
    """A setting read outside ``Settings`` has to join the list, or it is reported as a typo."""
    source = Path(server.__file__).parent
    named = {
        name
        for path in source.rglob("*.py")
        for name in re.findall(r'^[A-Z_]+ = "(MCP_UNIFI_[A-Z_]+)"', path.read_text(), re.M)
        + re.findall(r'environ[^\n]*"(MCP_UNIFI_[A-Z_]+)"', path.read_text())
    }
    assert "MCP_UNIFI_MODULES_ENABLED" in named, "this guard is reading nothing"
    assert named <= known_env_names()


def test_access_without_a_hub_is_named_at_startup() -> None:
    (line,) = config_mistakes(Settings(), env={"MCP_UNIFI_MODULES_ENABLED": "network, access"})
    assert "UNIFI_ACCESS_HOST" in line


def test_a_correct_configuration_is_silent() -> None:
    assert config_mistakes(Settings(), env=dict(os.environ)) == []


def test_startup_logs_the_mistakes(
    config_warnings: Callable[[], list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_UNIFI_READ_ONLY", "true")
    server.build_server(Settings(auth_required=False))
    assert any("Did you mean MCP_UNIFI_READONLY?" in line for line in config_warnings())


# ---------------------------------------------------------------------------
# main()
# ---------------------------------------------------------------------------


@pytest.fixture
def quiet_main(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "configure_logging", lambda **_: None)
    monkeypatch.setattr(FastMCP, "run", lambda self, **kwargs: None)
    monkeypatch.setattr(fastmcp.settings, "http_session_idle_timeout", 1.0)
    monkeypatch.setattr(fastmcp.settings, "show_server_banner", True)
    monkeypatch.delenv("FASTMCP_SHOW_SERVER_BANNER", raising=False)
    monkeypatch.setenv("MCP_TRANSPORT", "stdio")


@pytest.mark.parametrize(
    ("env", "says"),
    [
        ({"UNIFI_API_KEY": ""}, "there is no API key"),
        ({"MCP_TRANSPORT": "streamable-http"}, "MCP_TRANSPORT=stdio"),
        ({"MCP_UNIFI_MODULES_ENABLED": "networks"}, "Unknown module 'networks'"),
    ],
)
def test_a_configuration_mistake_exits_with_the_message_alone(
    env: dict[str, str], says: str, quiet_main: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit) as caught:
        server.main()
    # A string code is printed to stderr and exits 1, like the traceback did.
    assert str(caught.value.code).startswith("mcp-unifi cannot start: ")
    assert says in str(caught.value.code)


def test_startup_does_not_ask_pypi_for_a_fastmcp_update(quiet_main: None) -> None:
    """The banner's update check is the only thing the server sent off the network."""
    server.main()
    assert fastmcp.settings.show_server_banner is False


def test_the_banner_can_still_be_asked_for(
    quiet_main: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FASTMCP_SHOW_SERVER_BANNER", "true")
    server.main()
    assert fastmcp.settings.show_server_banner is True
