"""Per-client policy file (roadmap item 7, ADR 0015).

Four layers:

* Opt-in: no ``MCP_UNIFI_POLICY_FILE`` means no middleware and an unchanged
  tool list.
* Loading: every way a file can be wrong refuses startup, with a message that
  names a location and never a value (the #217 rule: no token or key in a
  startup error, cause chain included).
* Decisions: each rule on its own, the order they apply in, the tier ceiling
  at every tier, and the controller check with an explicit and an implicit
  (default) target.
* The stack: ``tools/list`` and ``tools/call`` agree for every registered
  tool, refusals are audited with ``denied_by="policy"`` and the rule that
  fired, and scope, policy and read-only each record only their own refusals.
"""

from __future__ import annotations

import json
import logging
import traceback
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from fastmcp import FastMCP
from fastmcp.server.auth import AccessToken
from fastmcp.tools import ToolResult
from pydantic import SecretStr

from mcp_unifi.audit import REDACTED, AuditLog, FileSink, set_audit_log
from mcp_unifi.config import ConfigurationError, ControllerConfig, Settings
from mcp_unifi.modules._audit import RISK_TIERS, risk_of, risk_rank
from mcp_unifi.modules.network._pending import get_pending_actions
from mcp_unifi.policy import (
    CONTROLLER_FROM_PREVIEW,
    POLICY_RULES,
    PolicyEntry,
    PolicyFileError,
    PolicyMiddleware,
    ToolFacts,
    load_policy,
    tool_facts,
)
from mcp_unifi.scoping import DENIED_BY_POLICY, DENIED_BY_READONLY, DENIED_BY_SCOPE
from mcp_unifi.server import build_server

TOKEN = "bearer-token-value-4d8e2c6a1f0b"
OTHER_TOKEN = "bearer-token-value-77aa0c3e9d51"
API_KEY = "api-key-value-9f3c1a7e5b2d"

#: One registered tool per tier, used for the ceiling tests.
TOOL_AT: dict[str, str] = {
    "low": "list_networks",
    "medium": "rename_device",
    "high": "block_client",
    "critical": "delete_vlan",
}


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _all_modules(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect,access")
    monkeypatch.delenv("MCP_UNIFI_POLICY_FILE", raising=False)
    # Keep a developer's own .env out of every Settings() built here.
    monkeypatch.chdir(tmp_path)


class _Identity:
    """Stand-in for ``fastmcp.server.dependencies.get_access_token``."""

    def __init__(self) -> None:
        self.client_id: str | None = None

    def __call__(self) -> Any:
        if self.client_id is None:
            return None
        return AccessToken(token="t-" + self.client_id, client_id=self.client_id, scopes=[])


@pytest.fixture
def identity(monkeypatch: pytest.MonkeyPatch) -> _Identity:
    ident = _Identity()
    monkeypatch.setattr("fastmcp.server.dependencies.get_access_token", ident)
    return ident


@pytest.fixture
def audit_path(tmp_path: Path) -> Iterator[Path]:
    path = tmp_path / "policy-audit.jsonl"
    set_audit_log(AuditLog(sink=FileSink(path)))
    yield path
    set_audit_log(None)


def _events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _write(tmp_path: Path, text: str, name: str = "policy.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _two_controllers() -> list[ControllerConfig]:
    return [
        ControllerConfig(name="home", host="stub", api_key=SecretStr(API_KEY)),
        ControllerConfig(name="lab", host="stub", api_key=SecretStr(API_KEY)),
    ]


def _http_settings(policy: Path | None, **overrides: Any) -> Settings:
    """HTTP transport, two named clients, two controllers with 'home' as default."""
    values: dict[str, Any] = {
        "stub_mode": True,
        "log_format": "text",
        "mcp_transport": "streamable-http",
        "auth_required": True,
        "auth_tokens": f"n8n:{TOKEN},claude:{OTHER_TOKEN}",
        "controllers": _two_controllers(),
        "default_controller": "home",
        "policy_file": policy,
    }
    values.update(overrides)
    return Settings(**values)


def _stdio_settings(policy: Path | None, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "stub_mode": True,
        "log_format": "text",
        "mcp_transport": "stdio",
        "policy_file": policy,
    }
    values.update(overrides)
    return Settings(**values)


def _middleware(server: FastMCP) -> list[Any]:
    return list(getattr(server, "middleware", []))


def _policy_mw(server: FastMCP) -> PolicyMiddleware:
    found = [m for m in _middleware(server) if isinstance(m, PolicyMiddleware)]
    assert len(found) == 1
    return found[0]


def _payload(result: ToolResult) -> Any:
    return json.loads(result.content[0].text)


def _rendered(exc: BaseException) -> str:
    return "".join(traceback.format_exception(exc))


class _Msg:
    def __init__(self, name: str, arguments: Any) -> None:
        self.name = name
        self.arguments = arguments


class _Ctx:
    """MiddlewareContext stand-in. The policy middleware reads only ``message``."""

    def __init__(self, name: str, arguments: Any = None) -> None:
        self.message = _Msg(name, arguments if arguments is not None else {})
        self.fastmcp_context = None


async def _passes(mw: PolicyMiddleware, name: str, arguments: Any = None) -> bool:
    """True when the middleware hands the call on; False when it refuses."""
    reached: list[str] = []

    async def call_next(ctx: Any) -> str:
        reached.append(name)
        return "dispatched"

    result = await mw.on_call_tool(_Ctx(name, arguments), call_next)  # type: ignore[arg-type]
    if reached:
        assert result == "dispatched"
        return True
    assert isinstance(result, ToolResult)
    return False


@pytest.fixture(scope="module")
def facts() -> dict[str, ToolFacts]:
    """Facts for every tool of all three modules (and their tiers registered)."""
    mp = pytest.MonkeyPatch()
    mp.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect,access")
    try:
        server = build_server(Settings(stub_mode=True, log_format="text", mcp_transport="stdio"))
    finally:
        mp.undo()
    return tool_facts(server)


# ---------------------------------------------------------------------------
# Opt-in: no file, no change
# ---------------------------------------------------------------------------


async def test_no_policy_file_installs_nothing_and_lists_every_tool() -> None:
    server = build_server(_stdio_settings(None))
    assert not any(isinstance(m, PolicyMiddleware) for m in _middleware(server))
    listed = [t.name for t in await server.list_tools()]
    unfiltered = [t.name for t in await server.list_tools(run_middleware=False)]
    assert listed == unfiltered
    assert len(listed) == 145


async def test_no_policy_file_lets_a_critical_call_through_on_http(identity: _Identity) -> None:
    """With no file, the HTTP stack with named clients reaches the tool as before."""
    server = build_server(_http_settings(None))
    assert not any(isinstance(m, PolicyMiddleware) for m in _middleware(server))
    identity.client_id = "n8n"
    listed = {t.name for t in await server.list_tools()}
    assert len(listed) == 145
    networks = _payload(await server.call_tool("list_networks", {"controller": "lab"}))
    preview = _payload(
        await server.call_tool(
            "delete_vlan", {"network_id": networks[0]["_id"], "controller": "lab"}
        )
    )
    assert preview.get("preview") is True


def test_policy_file_env_var_binds(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _write(tmp_path, "default: {max_risk: low}\n")
    monkeypatch.setenv("MCP_UNIFI_POLICY_FILE", str(path))
    settings = Settings(stub_mode=True, mcp_transport="stdio")
    assert settings.policy_file == path
    assert settings.safe_repr()["policy_file"] == str(path)


# ---------------------------------------------------------------------------
# Startup refusals: location only, never a value
# ---------------------------------------------------------------------------

#: (id, file text, a phrase the message must carry). Each file plants TOKEN or
#: API_KEY where a careless message would quote it.
BAD_FILES: list[tuple[str, str, str]] = [
    ("malformed-yaml", f"clients:\n  n8n: {{max_risk: [{TOKEN}\n", "is not valid YAML"),
    # Tags only an unsafe loader builds. Refused as YAML under SafeLoader; an
    # UnsafeLoader would build them and fail later on a different message.
    (
        "python-apply-tag",
        "default: {max_risk: !!python/object/apply:os.system ['true']}\n",
        "is not valid YAML",
    ),
    ("python-name-tag", "default: {max_risk: !!python/name:os.system }\n", "is not valid YAML"),
    (
        "python-object-tag",
        "default: !!python/object:collections.OrderedDict {}\n",
        "is not valid YAML",
    ),
    ("multi-document", "default: {max_risk: low}\n---\ndefault: {}\n", "more than one document"),
    ("not-a-mapping", f"- {TOKEN}\n", "must be a mapping"),
    ("unknown-top-level-key", f"defaults: {{max_risk: low}}\n{TOKEN}: 1\n", "top-level key"),
    ("no-entries", "clients: {}\n", "has no entries"),
    ("clients-not-a-mapping", f"clients: [{TOKEN}]\n", "clients must be a mapping"),
    ("entry-not-a-mapping", "default: low\n", "must be a mapping of any of"),
    ("entry-is-null", "clients:\n  n8n:\n", "must be a mapping of any of"),
    ("unknown-field", f"default: {{max_tier: high, {TOKEN}: 1}}\n", "has a field that is not"),
    ("invalid-tier", f"default: {{max_risk: {TOKEN}}}\n", "max_risk must be one of"),
    ("tier-wrong-case", "default: {max_risk: High}\n", "max_risk must be one of"),
    ("tier-not-a-string", "default: {max_risk: 3}\n", "max_risk must be one of"),
    ("unknown-tool-in-allow", f"default: {{allow: [list_networks, {TOKEN}]}}\n", "allow item 2"),
    ("unknown-tool-in-deny", f"default: {{deny: [{API_KEY}]}}\n", "deny item 1"),
    ("unknown-controller", f"default: {{controllers: [home, {API_KEY}]}}\n", "controllers item 2"),
    ("default-alias-is-not-a-name", "default: {controllers: [default]}\n", "controllers item 1"),
    ("empty-allow", "default: {allow: []}\n", "must be a non-empty list"),
    ("empty-controllers", "default: {controllers: []}\n", "must be a non-empty list"),
    ("list-of-non-strings", "default: {deny: [{a: 1}]}\n", "deny item 1"),
    ("client-keyed-by-token", f"clients:\n  {TOKEN}: {{max_risk: low}}\n", "clients entry 1"),
    ("client-unknown-id", "clients:\n  n8n: {}\n  n9n: {max_risk: low}\n", "clients entry 2"),
    (
        "duplicate-client",
        "clients:\n  n8n: {max_risk: low}\n  n8n: {}\n",
        "repeats a key at line 3",
    ),
    ("duplicate-field", "default: {max_risk: low, max_risk: critical}\n", "repeats a key"),
]


@pytest.mark.parametrize(
    ("text", "phrase"), [(t, p) for _, t, p in BAD_FILES], ids=[i for i, _, _ in BAD_FILES]
)
def test_a_bad_policy_file_refuses_startup_without_quoting_it(
    tmp_path: Path, text: str, phrase: str
) -> None:
    path = _write(tmp_path, text)
    with pytest.raises(PolicyFileError) as info:
        build_server(_http_settings(path))
    rendered = _rendered(info.value)
    assert phrase in str(info.value)
    assert "MCP_UNIFI_POLICY_FILE" in str(info.value)
    assert str(path) in str(info.value)
    assert TOKEN not in rendered
    assert OTHER_TOKEN not in rendered
    assert API_KEY not in rendered
    # It is a configuration error like every other startup refusal.
    assert isinstance(info.value, ConfigurationError)
    # Nothing behind it for a traceback to print.
    assert info.value.__cause__ is None
    assert info.value.__context__ is None


#: Files on which SafeLoader itself raises something other than a clean
#: ``YAMLError`` out of the parse: a control character (the reader rejects it
#: while the loader is being built), and a tag whose constructor raises a plain
#: ``ValueError`` quoting the value or an ``AttributeError``.
PARSE_ESCAPES: list[tuple[str, str, str]] = [
    ("control-character", f"default: {{max_risk: low}}\n# {TOKEN}\x07\n", "is not valid YAML"),
    ("bad-int-tag", f"default: {{max_risk: !!int {TOKEN}}}\n", "line 1, column 21"),
    ("bad-timestamp-tag", f"default: {{max_risk: !!timestamp 2026-99-99X{TOKEN}}}\n", "YAML tag"),
]


@pytest.mark.parametrize(
    ("text", "phrase"), [(t, p) for _, t, p in PARSE_ESCAPES], ids=[i for i, _, _ in PARSE_ESCAPES]
)
def test_a_parser_exception_is_turned_into_a_location_only_error(
    tmp_path: Path, text: str, phrase: str
) -> None:
    path = _write(tmp_path, text)
    with pytest.raises(PolicyFileError) as info:
        build_server(_stdio_settings(path))
    exc = info.value
    assert phrase in str(exc)
    assert TOKEN not in str(exc)
    assert TOKEN not in repr(exc)
    assert TOKEN not in _rendered(exc)
    assert exc.__cause__ is None
    assert exc.__context__ is None


def test_parse_escape_control_the_raw_loader_raises_something_else() -> None:
    """Control: without the boundary, each case escapes as a non-PolicyFileError."""
    import yaml

    for _, text, _ in PARSE_ESCAPES:
        with pytest.raises(Exception) as info:
            yaml.safe_load(text)
        assert not isinstance(info.value, PolicyFileError)
    with pytest.raises(ValueError, match=TOKEN):
        yaml.safe_load(PARSE_ESCAPES[1][1])


def test_bad_file_control_the_parser_message_would_leak() -> None:
    """Control: PyYAML's own message quotes the bad line, token included.

    So the malformed case above passes only because that message is withheld,
    not because the planted value never reached any message.
    """
    import yaml

    with pytest.raises(yaml.YAMLError) as info:
        yaml.safe_load(BAD_FILES[0][1])
    assert TOKEN in str(info.value)
    assert sum(TOKEN in t or API_KEY in t for _, t, _ in BAD_FILES) >= 8


def test_a_token_used_as_a_client_key_on_stdio_is_not_quoted(tmp_path: Path) -> None:
    """Stdio cannot check keys against tokens, so a bad entry is named by position."""
    path = _write(tmp_path, f"clients:\n  ok: {{}}\n  {TOKEN}: {{max_risk: nope}}\n")
    with pytest.raises(PolicyFileError) as info:
        build_server(_stdio_settings(path))
    assert "clients entry 2: max_risk must be one of" in str(info.value)
    assert TOKEN not in _rendered(info.value)


def test_a_missing_policy_file_refuses_startup(tmp_path: Path) -> None:
    path = tmp_path / "nope.yaml"
    with pytest.raises(PolicyFileError, match="does not exist"):
        build_server(_stdio_settings(path))


def test_an_unreadable_policy_file_refuses_startup(tmp_path: Path) -> None:
    """A directory is the portable unreadable path (chmod 000 means nothing to root)."""
    with pytest.raises(PolicyFileError, match="MCP_UNIFI_POLICY_FILE"):
        build_server(_stdio_settings(tmp_path))


def test_a_non_utf8_policy_file_refuses_startup(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_bytes(b"default: {max_risk: \xff\xfe}\n")
    with pytest.raises(PolicyFileError, match="cannot be read"):
        build_server(_stdio_settings(path))


def test_an_empty_policy_file_refuses_startup(tmp_path: Path) -> None:
    with pytest.raises(PolicyFileError, match="is empty"):
        build_server(_stdio_settings(_write(tmp_path, "\n")))


def test_a_tool_from_a_module_that_is_not_enabled_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``list_cameras`` is a real tool, but not one this server registers."""
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network")
    path = _write(tmp_path, "default: {allow: [list_cameras]}\n")
    with pytest.raises(PolicyFileError, match="check MCP_UNIFI_MODULES_ENABLED"):
        build_server(_stdio_settings(path))


def test_clients_entries_on_stdio_start_with_a_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Stdio authenticates nobody, so client entries are inert: warned, not refused."""
    caplog.set_level(logging.WARNING, logger="mcp_unifi.policy")
    path = _write(tmp_path, "default: {max_risk: low}\nclients:\n  anything: {}\n")
    build_server(_stdio_settings(path))
    assert any("only the default entry can apply" in r.getMessage() for r in caplog.records)


def test_a_valid_file_loads_every_field(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "default:\n  max_risk: low\n"
        "clients:\n  n8n:\n    controllers: [home]\n    max_risk: high\n"
        "    allow: [list_networks, block_client]\n    deny: [block_client]\n",
    )
    policy = load_policy(
        path,
        tool_names={"list_networks", "block_client"},
        controller_names={"home", "lab"},
        client_ids={"n8n"},
    )
    assert policy.default == PolicyEntry(label="default", max_risk="low")
    assert policy.clients["n8n"] == PolicyEntry(
        label="clients.n8n",
        controllers=frozenset({"home"}),
        max_risk="high",
        allow=frozenset({"list_networks", "block_client"}),
        deny=frozenset({"block_client"}),
    )


# ---------------------------------------------------------------------------
# Decisions, one rule at a time
# ---------------------------------------------------------------------------


def test_rule_ids_are_pinned() -> None:
    """Operators filter the audit log on these; renaming one breaks their queries."""
    assert POLICY_RULES == ("no_entry", "unknown_tool", "deny", "max_risk", "allow", "controllers")


def test_representative_tools_sit_at_the_tier_they_stand_for(facts: dict[str, ToolFacts]) -> None:
    for tier, tool in TOOL_AT.items():
        assert risk_of(tool) == tier
        assert tool in facts


@pytest.mark.parametrize("cap", RISK_TIERS)
def test_max_risk_boundary_at_every_tier(cap: str, facts: dict[str, ToolFacts]) -> None:
    entry = PolicyEntry(label="t", max_risk=cap)  # type: ignore[arg-type]
    for tier, tool in TOOL_AT.items():
        refusal = entry.tool_refusal(tool, facts[tool])
        if risk_rank(tier) <= risk_rank(cap):
            assert refusal is None, f"{tool} ({tier}) refused under max_risk {cap}"
        else:
            assert refusal is not None and refusal.rule == "max_risk", (tool, cap)


def test_allow_list_admits_only_its_tools(facts: dict[str, ToolFacts]) -> None:
    entry = PolicyEntry(label="t", allow=frozenset({"list_networks"}))
    assert entry.tool_refusal("list_networks", facts["list_networks"]) is None
    refusal = entry.tool_refusal("list_clients", facts["list_clients"])
    assert refusal is not None and refusal.rule == "allow"


def test_deny_wins_over_allow(facts: dict[str, ToolFacts]) -> None:
    entry = PolicyEntry(
        label="t", allow=frozenset({"list_networks"}), deny=frozenset({"list_networks"})
    )
    refusal = entry.tool_refusal("list_networks", facts["list_networks"])
    assert refusal is not None and refusal.rule == "deny"


def test_deny_alone_refuses_only_its_tools(facts: dict[str, ToolFacts]) -> None:
    entry = PolicyEntry(label="t", deny=frozenset({"restart_device"}))
    assert entry.tool_refusal("restart_device", facts["restart_device"]) is not None
    assert entry.tool_refusal("block_client", facts["block_client"]) is None


def test_allow_does_not_lift_the_tier_ceiling(facts: dict[str, ToolFacts]) -> None:
    """``update_firewall_policy`` is high; a medium cap refuses it even when allowed."""
    entry = PolicyEntry(label="t", max_risk="medium", allow=frozenset({"update_firewall_policy"}))
    refusal = entry.tool_refusal("update_firewall_policy", facts["update_firewall_policy"])
    assert refusal is not None and refusal.rule == "max_risk"


def test_an_unknown_tool_is_refused(facts: dict[str, ToolFacts]) -> None:
    entry = PolicyEntry(label="t")
    refusal = entry.tool_refusal("no_such_tool", None)
    assert refusal is not None and refusal.rule == "unknown_tool"
    # A registered name whose tier is missing is refused the same way.
    refusal = entry.tool_refusal("no_such_tool", facts["list_networks"])
    assert refusal is not None and refusal.rule == "unknown_tool"


def test_an_unrestricted_entry_refuses_nothing_registered(facts: dict[str, ToolFacts]) -> None:
    entry = PolicyEntry(label="t")
    assert [n for n, f in facts.items() if entry.tool_refusal(n, f) is not None] == []


def _resolver(default: str | None) -> Callable[[str], str]:
    names = {"home", "lab"}

    def resolve(name: str) -> str:
        if name in names:
            return name
        if name == "default" and default is not None:
            return default
        raise KeyError(name)

    return resolve


@pytest.mark.parametrize(
    ("arguments", "default", "allowed"),
    [
        ({"controller": "home"}, "home", True),
        ({"controller": "lab"}, "home", False),
        ({}, "home", True),  # implicit default resolves to an allowed controller
        ({}, "lab", False),  # implicit default resolves to a forbidden one
        ({"controller": "default"}, "lab", False),  # the alias, spelled out
        ({}, None, False),  # several controllers and no default: unresolvable
        ({"controller": "nope"}, "home", False),
        ({"controller": 7}, "home", False),
        (None, "home", True),
        ("not-a-mapping", "home", False),
    ],
)
def test_controller_allowlist_checks_the_resolved_target(
    arguments: Any, default: str | None, allowed: bool
) -> None:
    entry = PolicyEntry(label="t", controllers=frozenset({"home"}))
    refusal = entry.controller_refusal(ToolFacts("argument"), arguments, _resolver(default))
    assert (refusal is None) is allowed
    if refusal is not None:
        assert refusal.rule == "controllers"


def test_implicit_default_refusal_says_where_the_target_came_from() -> None:
    entry = PolicyEntry(label="t", controllers=frozenset({"home"}))
    refusal = entry.controller_refusal(ToolFacts("argument"), {}, _resolver("lab"))
    assert refusal is not None and "'lab' (resolved from the default)" in refusal.reason


def test_no_controller_list_means_no_controller_check() -> None:
    entry = PolicyEntry(label="t")
    assert (
        entry.controller_refusal(ToolFacts("argument"), {"controller": "x"}, _resolver(None))
        is None
    )


def test_a_tool_with_no_controller_argument_is_refused_to_a_restricted_entry() -> None:
    restricted = PolicyEntry(label="t", controllers=frozenset({"home"}))
    refusal = restricted.tool_refusal("list_networks", ToolFacts("none"))
    assert refusal is not None and refusal.rule == "controllers"
    assert PolicyEntry(label="t").tool_refusal("list_networks", ToolFacts("none")) is None


def test_tools_without_a_controller_argument_are_exactly_the_preview_set(
    facts: dict[str, ToolFacts],
) -> None:
    """Pins the transitive argument in ADR 0015 to the live registration.

    A new tool with no ``controller`` argument lands as ``none`` (refused to a
    restricted client) and fails this test, so exempting it is a decision.
    """
    assert {n for n, f in facts.items() if f.controller != "argument"} == CONTROLLER_FROM_PREVIEW
    assert all(facts[n].controller == "preview" for n in CONTROLLER_FROM_PREVIEW)
    assert {f.controller_default for f in facts.values() if f.controller == "argument"} == {
        "default"
    }


async def test_no_tool_takes_a_second_controller_argument() -> None:
    """A composite that took a second target would escape the one check made here."""
    server = build_server(_stdio_settings(None))
    for tool in await server.list_tools(run_middleware=False):
        extra = [p for p in tool.parameters.get("properties", {}) if "controller" in p.lower()]
        assert extra in ([], ["controller"]), (tool.name, extra)


# ---------------------------------------------------------------------------
# Which entry applies
# ---------------------------------------------------------------------------


async def test_a_client_with_no_entry_gets_the_default_entry(
    tmp_path: Path, identity: _Identity
) -> None:
    path = _write(tmp_path, "default: {max_risk: low}\nclients:\n  n8n: {}\n")
    mw = _policy_mw(build_server(_http_settings(path)))
    identity.client_id = "claude"
    assert await _passes(mw, "list_networks")
    assert not await _passes(mw, "block_client")
    identity.client_id = "n8n"
    assert await _passes(mw, "block_client")


async def test_a_client_with_no_entry_and_no_default_is_refused_everything(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    path = _write(tmp_path, "clients:\n  n8n: {}\n")
    server = build_server(_http_settings(path))
    mw = _policy_mw(server)
    identity.client_id = "claude"
    assert await server.list_tools() == []
    assert not await _passes(mw, "list_networks")
    error = _events(audit_path)[-1]["error"]
    assert error.startswith("[entry=(none) rule=no_entry]")
    assert "the file has no default entry" in error


async def test_no_identity_on_an_authenticated_transport_is_refused_despite_default(
    tmp_path: Path, identity: _Identity
) -> None:
    path = _write(tmp_path, "default: {}\n")
    server = build_server(_http_settings(path))
    identity.client_id = None
    assert await server.list_tools() == []
    assert not await _passes(_policy_mw(server), "list_networks")


async def test_a_missing_identity_is_named_as_the_reason_not_a_missing_default(
    tmp_path: Path, identity: _Identity, audit_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="mcp_unifi.policy")
    path = _write(tmp_path, "default: {}\n")
    server = build_server(_http_settings(path))
    identity.client_id = None
    assert not await _passes(_policy_mw(server), "list_networks")
    error = _events(audit_path)[-1]["error"]
    assert error.startswith("[entry=(none) rule=no_entry]")
    assert "no client identity" in error
    assert "no default entry" not in error
    warnings = [r.getMessage() for r in caplog.records if r.name == "mcp_unifi.policy"]
    assert any("no client identity" in w for w in warnings)
    assert not any("no default entry" in w for w in warnings)


async def test_stdio_gets_the_default_entry(tmp_path: Path) -> None:
    path = _write(tmp_path, "default: {max_risk: medium}\n")
    server = build_server(_stdio_settings(path))
    listed = {t.name for t in await server.list_tools()}
    assert "rename_device" in listed and "block_client" not in listed
    refused = _payload(await server.call_tool("block_client", {"mac": "aa:bb:cc:dd:ee:ff"}))
    assert refused == {
        "error": "Tool 'block_client' is not available to this client.",
        "stub_mode": True,
    }


async def test_http_with_auth_off_gets_the_default_entry(tmp_path: Path) -> None:
    path = _write(tmp_path, "default: {max_risk: low}\n")
    server = build_server(_http_settings(path, auth_required=False, auth_tokens=""))
    listed = {t.name for t in await server.list_tools()}
    assert "list_networks" in listed and "rename_device" not in listed


# ---------------------------------------------------------------------------
# The stack: list and call agree, refusals are audited
# ---------------------------------------------------------------------------

SAMPLE_POLICY = """\
default:
  max_risk: low
clients:
  n8n:
    controllers: [home]
    max_risk: high
    deny: [restart_device, block_client]
  claude:
    max_risk: critical
    allow: [list_networks, list_clients, rename_device, delete_vlan, update_firewall_policy,
            list_cameras, list_doors, confirm_destructive_action]
    deny: [delete_vlan]
"""


@pytest.mark.parametrize("client", ["n8n", "claude"])
async def test_list_and_call_agree_for_every_registered_tool(
    tmp_path: Path, identity: _Identity, client: str
) -> None:
    server = build_server(_http_settings(_write(tmp_path, SAMPLE_POLICY)))
    mw = _policy_mw(server)
    identity.client_id = client
    every = [t.name for t in await server.list_tools(run_middleware=False)]
    listed = {t.name for t in await server.list_tools()}
    assert 0 < len(listed) < len(every)
    disagree = []
    for name in every:
        # No controller argument: the default ('home') is the target, and it
        # is allowed for both clients, so only tool-level rules can refuse.
        if (name in listed) != await _passes(mw, name):
            disagree.append(name)
    assert disagree == []
    # And a listed tool is never callable on a controller the entry forbids.
    if client == "n8n":
        for name in listed - CONTROLLER_FROM_PREVIEW:
            assert not await _passes(mw, name, {"controller": "lab"}), name


async def test_sample_policy_lists_what_the_rules_say(tmp_path: Path, identity: _Identity) -> None:
    server = build_server(_http_settings(_write(tmp_path, SAMPLE_POLICY)))
    identity.client_id = "claude"
    assert {t.name for t in await server.list_tools()} == {
        "list_networks",
        "list_clients",
        "rename_device",
        "update_firewall_policy",
        "list_cameras",
        "list_doors",
        "confirm_destructive_action",
    }
    identity.client_id = "n8n"
    n8n = {t.name for t in await server.list_tools()}
    assert {"restart_device", "block_client", "delete_vlan", "update_vlan"}.isdisjoint(n8n)
    assert {"unblock_client", "update_firewall_policy", "list_networks"} <= n8n


async def test_refusal_is_audited_with_the_entry_and_rule_and_vague_to_the_client(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    path = _write(tmp_path, "clients:\n  n8n: {max_risk: medium}\n  claude: {}\n")
    server = build_server(_http_settings(path))
    identity.client_id = "n8n"
    secret = "policy-refused-but-still-a-secret"
    result = await server.call_tool(
        "create_wlan",
        {"name": "x", "passphrase": secret, "network_id": "n1", "controller": "lab"},
    )
    assert result.is_error is True  # type: ignore[attr-defined]
    payload = _payload(result)
    assert payload == {
        "error": "Tool 'create_wlan' is not available to this client.",
        "stub_mode": True,
    }
    for word in ("policy", "entry", "rule", "max_risk", "high", "medium"):
        assert word not in payload["error"].lower()
    assert secret not in result.content[0].text

    events = _events(audit_path)
    assert len(events) == 1
    ev = events[0]
    assert ev["denied_by"] == DENIED_BY_POLICY == "policy"
    assert ev["tool"] == "create_wlan"
    assert ev["client_id"] == "n8n"
    assert ev["controller"] == "lab"
    assert ev["success"] is False
    assert ev["result"] is None
    assert ev["args"]["passphrase"] == REDACTED
    assert secret not in audit_path.read_text()
    assert ev["error"].startswith("[entry=clients.n8n rule=max_risk] ")
    assert "risk tier is high, above the entry's max_risk of medium" in ev["error"]
    assert "MCP_UNIFI_POLICY_FILE" in ev["error"]


async def test_controller_refusal_with_the_implicit_default_reaches_no_tool(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    """``home`` is the default; an entry limited to ``lab`` must refuse a call naming none."""
    path = _write(tmp_path, "clients:\n  n8n: {controllers: [lab]}\n  claude: {}\n")
    server = build_server(_http_settings(path))
    identity.client_id = "n8n"
    refused = _payload(await server.call_tool("list_networks", {}))
    assert (
        refused["error"]
        == "Tool 'list_networks' is not available to this client on that controller."
    )
    ev = _events(audit_path)[-1]
    assert "[entry=clients.n8n rule=controllers]" in ev["error"]
    assert "'home' (resolved from the default)" in ev["error"]
    assert ev["controller"] == "default"

    allowed = _payload(await server.call_tool("list_networks", {"controller": "lab"}))
    assert isinstance(allowed, list) and allowed


async def test_a_controller_restricted_client_cannot_queue_a_delete_elsewhere(
    tmp_path: Path, identity: _Identity
) -> None:
    """The preview is where the controller is checked; no token, nothing to confirm."""
    path = _write(tmp_path, "clients:\n  n8n: {controllers: [home]}\n  claude: {}\n")
    server = build_server(_http_settings(path))
    identity.client_id = "n8n"
    home_nets = _payload(await server.call_tool("list_networks", {"controller": "home"}))
    network_id = home_nets[0]["_id"]

    refused = _payload(
        await server.call_tool("delete_vlan", {"network_id": network_id, "controller": "lab"})
    )
    assert "error" in refused
    assert len(get_pending_actions()) == 0

    preview = _payload(
        await server.call_tool("delete_vlan", {"network_id": network_id, "controller": "home"})
    )
    assert preview["controller"] == "home"
    done = _payload(
        await server.call_tool("confirm_destructive_action", {"token": preview["token"]})
    )
    assert done.get("deleted") is True


async def test_a_client_capped_below_critical_can_preview_but_not_confirm(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    """ADR 0012's conservative failure, kept by ADR 0015: confirm is critical."""
    path = _write(tmp_path, "clients:\n  n8n: {max_risk: high}\n  claude: {}\n")
    server = build_server(_http_settings(path))
    identity.client_id = "n8n"
    leases = _payload(await server.call_tool("list_dhcp_leases", {}))
    assert risk_of("delete_static_dhcp_lease") == "high"
    preview = _payload(
        await server.call_tool("delete_static_dhcp_lease", {"lease_id": leases[0]["_id"]})
    )
    assert preview.get("preview") is True
    refused = _payload(
        await server.call_tool("confirm_destructive_action", {"token": preview["token"]})
    )
    assert "error" in refused
    assert "[entry=clients.n8n rule=max_risk]" in _events(audit_path)[-1]["error"]
    assert preview["token"] in get_pending_actions()


# ---------------------------------------------------------------------------
# Order: scope, then policy, then read-only; one record per refusal
# ---------------------------------------------------------------------------


def test_middleware_order_is_scope_policy_readonly(tmp_path: Path) -> None:
    path = _write(tmp_path, "default: {}\n")
    server = build_server(
        _http_settings(path, readonly=True, auth_tokens=f"n8n:{TOKEN}:network,claude:{OTHER_TOKEN}")
    )
    names = [type(m).__name__ for m in _middleware(server)]
    assert names.index("ScopeMiddleware") < names.index("PolicyMiddleware")
    assert names.index("PolicyMiddleware") < names.index("WriteGateMiddleware")


async def test_a_scope_refusal_is_not_re_audited_by_policy(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    path = _write(tmp_path, "clients:\n  n8n: {deny: [list_cameras]}\n  claude: {}\n")
    server = build_server(
        _http_settings(path, auth_tokens=f"n8n:{TOKEN}:network,claude:{OTHER_TOKEN}")
    )
    identity.client_id = "n8n"
    await server.call_tool("list_cameras", {})
    assert [e["denied_by"] for e in _events(audit_path)] == [DENIED_BY_SCOPE]


async def test_a_policy_refusal_is_not_re_audited_by_readonly(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    path = _write(tmp_path, "clients:\n  n8n: {deny: [create_vlan]}\n  claude: {}\n")
    server = build_server(_http_settings(path, readonly=True))
    identity.client_id = "n8n"
    await server.call_tool("create_vlan", {"name": "x", "vlan_id": 77, "subnet": "10.0.77.0/24"})
    assert [e["denied_by"] for e in _events(audit_path)] == [DENIED_BY_POLICY]


async def test_a_call_policy_permits_still_meets_readonly(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    path = _write(tmp_path, "clients:\n  n8n: {}\n  claude: {}\n")
    server = build_server(_http_settings(path, readonly=True))
    identity.client_id = "n8n"
    await server.call_tool("create_vlan", {"name": "x", "vlan_id": 77, "subnet": "10.0.77.0/24"})
    assert [e["denied_by"] for e in _events(audit_path)] == [DENIED_BY_READONLY]


async def test_a_permitted_call_writes_no_refusal(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    path = _write(tmp_path, "clients:\n  n8n: {max_risk: low, controllers: [home]}\n  claude: {}\n")
    server = build_server(_http_settings(path))
    identity.client_id = "n8n"
    assert isinstance(_payload(await server.call_tool("list_networks", {})), list)
    assert [e["denied_by"] for e in _events(audit_path)] == [None]


# ---------------------------------------------------------------------------
# The documented sample is a working file
# ---------------------------------------------------------------------------

AUTH_GUIDE = Path(__file__).resolve().parent.parent / "docs/site/src/content/docs/guides/auth.md"


def _documented_sample() -> str:
    text = AUTH_GUIDE.read_text(encoding="utf-8")
    section = text.split("## Per-client policy file", 1)[1]
    return section.split("```yaml\n", 1)[1].split("```", 1)[0]


async def test_the_sample_in_the_auth_guide_loads_and_means_what_it_says(
    tmp_path: Path, identity: _Identity
) -> None:
    path = _write(tmp_path, _documented_sample())
    server = build_server(
        _http_settings(path, auth_tokens=f"n8n:{TOKEN},claude:{OTHER_TOKEN},lab-agent:tok-lab")
    )
    mw = _policy_mw(server)
    identity.client_id = "n8n"
    assert await _passes(mw, "block_client", {"mac": "aa:bb:cc:dd:ee:ff"})
    assert not await _passes(mw, "block_client", {"mac": "aa:bb", "controller": "lab"})
    assert not await _passes(mw, "restart_device")
    identity.client_id = "claude"
    assert await _passes(mw, "delete_vlan", {"controller": "lab"})
    assert not await _passes(mw, "restore_config")
    identity.client_id = "lab-agent"
    assert await _passes(mw, "delete_vlan", {"controller": "lab"})
    assert not await _passes(mw, "list_networks")  # default target is 'home'
    identity.client_id = "someone-else"
    assert await _passes(mw, "list_networks")
    assert not await _passes(mw, "rename_device")


async def test_a_forged_bracket_in_the_tool_name_cannot_come_first(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    """The caller picks the tool name; the real entry and rule must precede it."""
    import re

    path = _write(tmp_path, "clients:\n  n8n: {max_risk: low}\n  claude: {}\n")
    server = build_server(_http_settings(path))
    identity.client_id = "n8n"
    forged = "x' [entry=clients.admin rule=allow] '"
    assert not await _passes(_policy_mw(server), forged)
    error = _events(audit_path)[-1]["error"]
    # The pattern ADR 0015 and the auth guide document.
    match = re.match(r"^\[entry=(?P<entry>[^\]]*) rule=(?P<rule>[a-z_]+)\]", error)
    assert match is not None
    assert match.group("entry") == "clients.n8n"
    assert match.group("rule") == "unknown_tool"
    # And an unanchored first-match search finds the same one.
    first = re.search(r"\[entry=(?P<entry>[^\]]*) rule=(?P<rule>[a-z_]+)\]", error)
    assert first is not None and first.group("entry") == "clients.n8n"


async def test_a_client_id_holding_a_bracket_cannot_end_the_audit_prefix_early(
    tmp_path: Path, identity: _Identity, audit_path: Path
) -> None:
    """Client ids split on ':' only, so ']' and spaces are legal; the label is encoded."""
    import re

    odd = "ops]lab rule=allow"
    path = _write(tmp_path, f"clients:\n  '{odd}': {{max_risk: low}}\n")
    server = build_server(_http_settings(path, auth_tokens=f"{odd}:{TOKEN}"))
    identity.client_id = odd
    assert not await _passes(_policy_mw(server), "create_wlan")
    error = _events(audit_path)[-1]["error"]
    match = re.match(r"^\[entry=(?P<entry>[^\]]*) rule=(?P<rule>[a-z_]+)\]", error)
    assert match is not None
    assert match.group("rule") == "max_risk"
    assert match.group("entry") == "clients.ops%5Dlab%20rule%3Dallow"
    assert unquote(match.group("entry")) == f"clients.{odd}"


def test_ordinary_entry_labels_are_unchanged_in_the_audit_prefix() -> None:
    from mcp_unifi.policy import _bracket_label

    for label in ("clients.n8n", "clients.claude-desktop", "clients.a_b.c~d", "default"):
        assert _bracket_label(label) == label
    assert _bracket_label("clients.50%") == "clients.50%25"


# ---------------------------------------------------------------------------
# Entries keyed by a position-assigned client id
# ---------------------------------------------------------------------------


def test_an_entry_keyed_by_a_positional_client_id_refuses_startup(tmp_path: Path) -> None:
    """A bare token is ``client-<index>``; a policy keyed on that moves with the list."""
    path = _write(tmp_path, "clients:\n  client-0: {max_risk: low}\n")
    settings = _http_settings(path, auth_tokens=f"{TOKEN},claude:{OTHER_TOKEN}")
    with pytest.raises(PolicyFileError) as info:
        build_server(settings)
    message = str(info.value)
    assert "clients entry 'client-0' is keyed by a client id that was assigned by position" in (
        message
    )
    assert "name:token" in message
    assert TOKEN not in _rendered(info.value)


def test_positional_id_control_inserting_a_token_moves_the_id() -> None:
    """Why it is refused: the same token answers to a different id after an insert."""
    before = Settings(stub_mode=True, auth_tokens=f"{TOKEN},claude:{OTHER_TOKEN}")
    after = Settings(stub_mode=True, auth_tokens=f"new:{'c' * 64},{TOKEN},claude:{OTHER_TOKEN}")
    assert before.auth_token_map[TOKEN]["client_id"] == "client-0"
    assert after.auth_token_map[TOKEN]["client_id"] == "client-1"
    assert before.auth_positional_client_ids == {"client-0"}
    assert after.auth_positional_client_ids == {"client-1"}


def test_a_client_the_operator_named_client_0_is_accepted(tmp_path: Path) -> None:
    """Only the parser's own names are refused; the same text typed as a name is fixed."""
    path = _write(tmp_path, "clients:\n  client-0: {max_risk: low}\n")
    settings = _http_settings(path, auth_tokens=f"client-0:{TOKEN},claude:{OTHER_TOKEN}")
    assert settings.auth_positional_client_ids == set()
    policy = _policy_mw(build_server(settings))._policy
    assert policy.clients["client-0"].max_risk == "low"


def test_a_positional_client_still_gets_the_default_entry(tmp_path: Path) -> None:
    """Bare tokens are not refused, only entries keyed on their ids."""
    path = _write(tmp_path, "default: {max_risk: low}\nclients:\n  claude: {}\n")
    settings = _http_settings(path, auth_tokens=f"{TOKEN},claude:{OTHER_TOKEN}")
    policy = _policy_mw(build_server(settings))._policy
    assert policy.entry_for("client-0") is policy.default
