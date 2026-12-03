"""Per-client policy file: controllers, maximum risk tier, tool allow and deny lists.

A bearer token's scope is per module (:class:`mcp_unifi.scoping.ScopeMiddleware`),
so any token that reaches the Network module reaches every configured
controller and every Network tool, ``delete_vlan`` included. The policy file
narrows that per client. It is opt-in (ADR 0007): with no
``MCP_UNIFI_POLICY_FILE`` this module installs nothing and the server behaves
exactly as before. The decision record is ADR 0015.

File shape
----------
.. code-block:: yaml

    default:                 # optional: any client without an entry of its own
      max_risk: low
    clients:                 # optional: keyed by client id, never by token
      n8n:
        controllers: [home]  # allowlist; checked after the default is resolved
        max_risk: high       # low | medium | high | critical
        allow: [list_clients, block_client, unblock_client]
        deny: [restart_device]

Every field narrows and none widens. A missing field narrows nothing on its
axis. A call is permitted only when every rule passes, checked in this order,
and the first rule that fails is the one the audit record names:

``no_entry``
    The caller has no entry and there is no ``default`` (fail closed), or the
    caller has no identity on a transport that authenticates every request.
``unknown_tool``
    The name is not a registered tool with a declared risk tier
    (:func:`mcp_unifi.modules._audit.risk_of` is ``None``).
``deny``
    The tool is on the entry's ``deny`` list. Deny wins over allow.
``max_risk``
    The tool's tier is above the entry's ``max_risk``. Being on ``allow`` does
    not lift it: ``allow`` narrows, it never raises the ceiling.
``allow``
    The entry has an ``allow`` list and the tool is not on it.
``controllers``
    The entry has a ``controllers`` list and the call's target is not on it.
    The target is the ``controller`` argument, or the tool's default when the
    argument is left out, resolved through
    :meth:`mcp_unifi.dispatcher.ControllerRegistry.resolve_name` exactly as the
    tool body will resolve it. So a call that names no controller is checked
    against the controller it will actually reach, not the word ``default``.

Placement
---------
Installed by :func:`install_policy_middleware` from ``build_server``, after
scope and before the read-only write gate, so the order is scope, policy,
read-only. A call one of them refuses returns without calling the next, so it
is recorded once, by the gate that refused it.

What a refusal looks like
-------------------------
The caller gets the same envelope and the same wording as a scope refusal
(``Tool 'x' is not available to this client.``) and nothing about entries,
rules or tiers, so a client cannot map its own policy by probing (ADR 0006).
A controller refusal adds only "on that controller", which tells the caller
nothing it did not send. The audit record is the other side of that wall:
``denied_by="policy"``, and ``error`` names the entry and the rule as
``[entry=<entry> rule=<rule>]`` followed by the reason.

Startup errors name the file and the location of the problem, never a value
from the file. A ``clients`` key is someone's guess at a client id, and the
likeliest wrong guess is a pasted bearer token, so keys that are not
configured client ids are referred to by position only.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import yaml
from fastmcp.server.middleware.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import Tool
from mcp import types as mt

from mcp_unifi import tls
from mcp_unifi.config import ConfigurationError
from mcp_unifi.dispatcher import DEFAULT_CONTROLLER_ALIAS, _iter_registered_tools
from mcp_unifi.modules._audit import RISK_TIERS, Risk, risk_of, risk_rank
from mcp_unifi.scoping import (
    DENIED_BY_POLICY,
    _current_client_id,
    _record_refusal,
    refusal_result,
)

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings
    from mcp_unifi.dispatcher import ControllerRegistry

logger = logging.getLogger("mcp_unifi.policy")

#: The environment variable that names the file. Every startup error starts with it.
POLICY_FILE_ENV = "MCP_UNIFI_POLICY_FILE"

#: Rule ids, in the order they are checked. Pinned by ``tests/test_policy.py``
#: because an operator's ``jq`` filter keys on them.
RULE_NO_ENTRY = "no_entry"
RULE_UNKNOWN_TOOL = "unknown_tool"
RULE_DENY = "deny"
RULE_MAX_RISK = "max_risk"
RULE_ALLOW = "allow"
RULE_CONTROLLERS = "controllers"
POLICY_RULES: tuple[str, ...] = (
    RULE_NO_ENTRY,
    RULE_UNKNOWN_TOOL,
    RULE_DENY,
    RULE_MAX_RISK,
    RULE_ALLOW,
    RULE_CONTROLLERS,
)

#: Tools that take no ``controller`` argument because the controller they act
#: on was fixed by an earlier, policy-checked call. ``confirm_destructive_action``
#: runs a preview another tool queued; that tool's ``controller`` was checked
#: when the preview was made, and only the same client can claim the token
#: (``PendingActionsRegistry.claim``). Any other tool without a ``controller``
#: argument is refused to a client whose entry restricts controllers, because
#: its target cannot be checked. ``tests/test_policy.py`` pins this set against
#: the live registration, so a new tool of either kind is a deliberate edit.
CONTROLLER_FROM_PREVIEW: frozenset[str] = frozenset({"confirm_destructive_action"})

_TOP_LEVEL_KEYS = ("default", "clients")
_ENTRY_KEYS = ("controllers", "max_risk", "allow", "deny")


class PolicyFileError(ConfigurationError):
    """The policy file cannot be used; the server refuses to start.

    The message names :data:`POLICY_FILE_ENV`, the path and where in the file
    the problem is, and never a value read from it.
    """


@dataclass(frozen=True)
class ToolFacts:
    """What the policy needs to know about one registered tool.

    ``controller`` says where its target comes from: an ``argument`` (with
    ``controller_default`` used when the caller leaves it out), an earlier
    ``preview`` (:data:`CONTROLLER_FROM_PREVIEW`), or ``none``.
    """

    controller: Literal["argument", "preview", "none"]
    controller_default: str = DEFAULT_CONTROLLER_ALIAS


@dataclass(frozen=True)
class Refusal:
    """One rule that refused a call: its id (:data:`POLICY_RULES`) and why."""

    rule: str
    reason: str


@dataclass(frozen=True)
class PolicyEntry:
    """One client's rules, or the ``default`` entry. ``None`` means unrestricted."""

    label: str
    controllers: frozenset[str] | None = None
    max_risk: Risk = "critical"
    allow: frozenset[str] | None = None
    deny: frozenset[str] = frozenset()

    def tool_refusal(self, tool_name: str, facts: ToolFacts | None) -> Refusal | None:
        """The first tool-level rule that refuses ``tool_name``, or ``None``.

        Independent of arguments, so it is also the ``tools/list`` filter:
        a tool it refuses is hidden, and a tool it passes is callable on at
        least one controller the entry allows.
        """
        tier = risk_of(tool_name)
        if facts is None or tier is None:
            return Refusal(RULE_UNKNOWN_TOOL, "not a registered tool with a declared risk tier")
        if tool_name in self.deny:
            return Refusal(RULE_DENY, "the tool is on the entry's deny list")
        if risk_rank(tier) > risk_rank(self.max_risk):
            return Refusal(
                RULE_MAX_RISK,
                f"the tool's risk tier is {tier}, above the entry's max_risk of {self.max_risk}",
            )
        if self.allow is not None and tool_name not in self.allow:
            return Refusal(RULE_ALLOW, "the entry has an allow list and the tool is not on it")
        if self.controllers is not None and facts.controller == "none":
            return Refusal(
                RULE_CONTROLLERS,
                "the entry restricts controllers and the tool takes no controller "
                "argument, so its target cannot be checked",
            )
        return None

    def controller_refusal(
        self,
        facts: ToolFacts,
        arguments: object,
        resolve: Callable[[str], str],
    ) -> Refusal | None:
        """Refuse a call whose resolved target controller is not on the entry's list."""
        if self.controllers is None or facts.controller != "argument":
            return None
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            return Refusal(RULE_CONTROLLERS, "the call's arguments are not a mapping")
        explicit = "controller" in arguments
        requested = arguments["controller"] if explicit else facts.controller_default
        if not isinstance(requested, str):
            return Refusal(RULE_CONTROLLERS, "the controller argument is not a string")
        try:
            resolved = resolve(requested)
        except Exception:
            # An unknown name, or the default alias with several controllers
            # and none named as default. The tool would fail too; the policy
            # refuses first because it cannot show the target is allowed.
            return Refusal(
                RULE_CONTROLLERS, "the target does not resolve to a configured controller"
            )
        if resolved in self.controllers:
            return None
        how = "named in the call" if explicit else "resolved from the default"
        return Refusal(
            RULE_CONTROLLERS,
            f"the call targets controller {resolved!r} ({how}), which is not on the "
            "entry's controllers list",
        )


@dataclass(frozen=True)
class ClientPolicy:
    """A loaded, validated policy file."""

    path: Path
    default: PolicyEntry | None
    clients: Mapping[str, PolicyEntry]

    def entry_for(self, client_id: str | None) -> PolicyEntry | None:
        """The caller's own entry, else ``default``, else ``None`` (refuse)."""
        if client_id is not None and client_id in self.clients:
            return self.clients[client_id]
        return self.default


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


class _DuplicateKeyError(Exception):
    def __init__(self, line: int, column: int) -> None:
        super().__init__(line, column)
        self.line = line
        self.column = column


class _UniqueKeyLoader(yaml.SafeLoader):
    """``SafeLoader`` that refuses a mapping with the same key twice.

    PyYAML keeps the last of two equal keys without a word. Here that would
    let a second ``n8n:`` entry silently replace a stricter first one.
    """


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    seen: set[Any] = set()
    for key_node, _value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in seen
        except TypeError:
            continue  # unhashable; construct_mapping raises its own error below
        if duplicate:
            mark = key_node.start_mark
            raise _DuplicateKeyError(mark.line + 1, mark.column + 1)
        seen.add(key)
    return loader.construct_mapping(node, deep=True)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _parse_yaml(text: str, path: Path) -> object:
    loader = _UniqueKeyLoader(text)
    try:
        return loader.get_single_data()
    except _DuplicateKeyError as exc:
        raise PolicyFileError(
            f"{POLICY_FILE_ENV}: {path} repeats a key at line {exc.line}, column "
            f"{exc.column}. Each client may have one entry, and each entry each field once."
        ) from None
    except yaml.YAMLError as exc:
        # Same rule as the controllers file: the parser's own message quotes
        # the offending line, so keep the position and drop the rest.
        mark = getattr(exc, "problem_mark", None)
        where = (
            f" at line {mark.line + 1}, column {mark.column + 1}"
            if mark is not None and hasattr(mark, "line")
            else ""
        )
        raise PolicyFileError(
            f"{POLICY_FILE_ENV}: {path} is not valid YAML{where}. The parser's message is "
            "withheld because it quotes the file; open it at that position."
        ) from None
    finally:
        loader.dispose()


def _name_set(
    raw: Mapping[Any, Any],
    field: str,
    where: str,
    known: Collection[str],
    what: str,
) -> frozenset[str] | None:
    if field not in raw:
        return None
    value = raw[field]
    if not isinstance(value, list) or not value:
        raise PolicyFileError(
            f"{where}: {field} must be a non-empty list of names. Leave the field out "
            "to place no limit on it."
        )
    for index, item in enumerate(value, start=1):
        if not isinstance(item, str) or item not in known:
            raise PolicyFileError(f"{where}: {field} item {index} is not {what}.")
    return frozenset(value)


def _parse_entry(
    raw: object,
    where: str,
    label: str,
    *,
    tool_names: Collection[str],
    controller_names: Collection[str],
) -> PolicyEntry:
    fields = ", ".join(_ENTRY_KEYS)
    if not isinstance(raw, dict):
        raise PolicyFileError(f"{where} must be a mapping of any of: {fields}.")
    if any(key not in _ENTRY_KEYS for key in raw):
        raise PolicyFileError(f"{where} has a field that is not one of: {fields}.")
    max_risk: Risk = "critical"
    if "max_risk" in raw:
        value = raw["max_risk"]
        if not isinstance(value, str) or value not in RISK_TIERS:
            raise PolicyFileError(f"{where}: max_risk must be one of {', '.join(RISK_TIERS)}.")
        max_risk = RISK_TIERS[risk_rank(value)]
    tools_what = "a tool this server registers (check MCP_UNIFI_MODULES_ENABLED)"
    return PolicyEntry(
        label=label,
        controllers=_name_set(
            raw, "controllers", where, controller_names, "a configured controller name"
        ),
        max_risk=max_risk,
        allow=_name_set(raw, "allow", where, tool_names, tools_what),
        deny=_name_set(raw, "deny", where, tool_names, tools_what) or frozenset(),
    )


def load_policy(
    path: Path,
    *,
    tool_names: Collection[str],
    controller_names: Collection[str],
    client_ids: Collection[str] | None,
) -> ClientPolicy:
    """Read and validate a policy file, or raise :class:`PolicyFileError`.

    Args:
        path: The file ``MCP_UNIFI_POLICY_FILE`` names.
        tool_names: Every tool this server registered. A name outside it in
            ``allow`` or ``deny`` is a startup error.
        controller_names: Every configured controller name.
        client_ids: The client ids the server authenticates, or ``None`` when
            it authenticates nobody (stdio, or HTTP with auth off). When given,
            every ``clients`` key must be one of them, because a typo would
            send that client to ``default`` instead of its own entry.
    """
    try:
        text = tls.read_text_file(path, POLICY_FILE_ENV)
    except ValueError as exc:
        raise PolicyFileError(str(exc)) from None
    raw = _parse_yaml(text, path)
    head = f"{POLICY_FILE_ENV}: {path}"
    if not isinstance(raw, dict):
        raise PolicyFileError(f"{head} must be a mapping with 'default', 'clients' or both.")
    if any(key not in _TOP_LEVEL_KEYS for key in raw):
        raise PolicyFileError(f"{head} has a top-level key other than 'default' and 'clients'.")

    default: PolicyEntry | None = None
    if "default" in raw:
        default = _parse_entry(
            raw["default"],
            f"{head}: the default entry",
            "default",
            tool_names=tool_names,
            controller_names=controller_names,
        )

    clients: dict[str, PolicyEntry] = {}
    raw_clients = raw.get("clients", {})
    if not isinstance(raw_clients, dict):
        raise PolicyFileError(f"{head}: clients must be a mapping of client id to entry.")
    for position, (key, value) in enumerate(raw_clients.items(), start=1):
        if not isinstance(key, str) or not key:
            raise PolicyFileError(f"{head}: clients entry {position} has a key that is not a name.")
        known_id = client_ids is not None and key in client_ids
        if client_ids is not None and not known_id:
            raise PolicyFileError(
                f"{head}: clients entry {position} is not a client id configured in "
                "MCP_UNIFI_AUTH_TOKENS or MCP_UNIFI_AUTH_TOKEN_FILE. Entries are keyed "
                "by client id (the name before the first ':'), never by token."
            )
        # Name the entry only when its key is a configured client id; any
        # other key could be a pasted token, so it is referred to by position.
        where = f"{head}: clients entry " + (repr(key) if known_id else str(position))
        clients[key] = _parse_entry(
            value,
            where,
            f"clients.{key}",
            tool_names=tool_names,
            controller_names=controller_names,
        )

    if default is None and not clients:
        raise PolicyFileError(
            f"{head} has no entries. Add a 'default' entry, a 'clients' entry, or both; "
            f"to turn the policy off, unset {POLICY_FILE_ENV}."
        )
    return ClientPolicy(path=path, default=default, clients=clients)


# ---------------------------------------------------------------------------
# Enforcement
# ---------------------------------------------------------------------------


def tool_facts(mcp: FastMCP) -> dict[str, ToolFacts]:
    """Read :class:`ToolFacts` for every tool registered on ``mcp``."""
    facts: dict[str, ToolFacts] = {}
    for tool in _iter_registered_tools(mcp):
        name = getattr(tool, "name", "")
        if not name:
            continue
        properties = (getattr(tool, "parameters", None) or {}).get("properties", {})
        if "controller" in properties:
            default = properties["controller"].get("default")
            facts[name] = ToolFacts(
                "argument",
                default if isinstance(default, str) else DEFAULT_CONTROLLER_ALIAS,
            )
        elif name in CONTROLLER_FROM_PREVIEW:
            facts[name] = ToolFacts("preview")
        else:
            facts[name] = ToolFacts("none")
    return facts


class PolicyMiddleware(Middleware):
    """Hide and refuse what the caller's policy entry does not permit.

    Args:
        policy: The loaded file.
        tools: :func:`tool_facts` for every registered tool.
        resolve_controller: Maps a ``controller`` argument to the configured
            name the tool will reach (``ControllerRegistry.resolve_name``).
            Raises for a name that does not resolve.
        identity_required: True when the transport authenticates every
            request. A call with no identity is then an anomaly and is
            refused, as :class:`~mcp_unifi.scoping.ScopeMiddleware` refuses
            it, instead of being given the ``default`` entry.
        stub_mode: Echoed in the refusal envelope.
    """

    def __init__(
        self,
        policy: ClientPolicy,
        *,
        tools: Mapping[str, ToolFacts],
        resolve_controller: Callable[[str], str],
        identity_required: bool,
        stub_mode: bool,
    ) -> None:
        self._policy = policy
        self._tools = dict(tools)
        self._resolve = resolve_controller
        self._identity_required = identity_required
        self._stub_mode = stub_mode
        self._unmatched_logged: set[str] = set()

    def _entry(self) -> PolicyEntry | None:
        client_id = _current_client_id()
        if client_id is None and self._identity_required:
            self._log_unmatched("<no-identity>")
            return None
        entry = self._policy.entry_for(client_id)
        if entry is None:
            self._log_unmatched(client_id or "<anonymous>")
        return entry

    def _log_unmatched(self, key: str) -> None:
        # Once per distinct key, so a client cannot fill the log.
        if key in self._unmatched_logged:
            return
        self._unmatched_logged.add(key)
        logger.warning(
            "policy file has no entry for this caller and no default entry; refusing",
            extra={"client_id": key},
        )

    def decide(
        self, entry: PolicyEntry | None, tool_name: str, arguments: object
    ) -> Refusal | None:
        """The first rule that refuses this call, or ``None`` to let it through."""
        if entry is None:
            return Refusal(
                RULE_NO_ENTRY, "no entry matches this caller and the file has no default entry"
            )
        facts = self._tools.get(tool_name)
        refusal = entry.tool_refusal(tool_name, facts)
        if refusal is not None or facts is None:
            return refusal
        return entry.controller_refusal(facts, arguments, self._resolve)

    async def on_list_tools(
        self,
        context: MiddlewareContext[mt.ListToolsRequest],
        call_next: CallNext[mt.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        tools = await call_next(context)
        entry = self._entry()
        if entry is None:
            return []
        return [t for t in tools if entry.tool_refusal(t.name, self._tools.get(t.name)) is None]

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        tool_name = context.message.name
        entry = self._entry()
        refusal = self.decide(entry, tool_name, getattr(context.message, "arguments", None))
        if refusal is None:
            return await call_next(context)
        # Vague on purpose, and worded like a scope refusal (ADR 0006). The
        # controller variant tells the caller nothing it did not send.
        message = f"Tool {tool_name!r} is not available to this client"
        message += " on that controller." if refusal.rule == RULE_CONTROLLERS else "."
        label = entry.label if entry is not None else "(none)"
        await _record_refusal(
            context,
            tool_name=tool_name,
            denied_by=DENIED_BY_POLICY,
            error=(
                f"{message} Refused by the per-client policy file ({POLICY_FILE_ENV}) "
                f"[entry={label} rule={refusal.rule}]: {refusal.reason}. "
                "No call was made to the controller."
            ),
        )
        return refusal_result(message, stub_mode=self._stub_mode)


def _authenticated_client_ids(settings: Settings) -> set[str] | None:
    """Client ids the server authenticates, or ``None`` when it authenticates nobody."""
    if settings.mcp_transport == "stdio":
        return None
    scopes = settings.auth_client_scopes
    return set(scopes) if scopes else None


def install_policy_middleware(
    mcp: FastMCP, settings: Settings, registry: ControllerRegistry
) -> PolicyMiddleware | None:
    """Load ``MCP_UNIFI_POLICY_FILE`` and install its middleware; no-op when unset.

    Call after the modules are registered (the file is checked against the
    registered tool names) and after the scope middleware is added, so the
    order is scope, then policy, then read-only.

    Raises:
        PolicyFileError: the file is missing, unreadable, malformed, or names a
            tool, controller, tier or client id this server does not have.
    """
    if settings.policy_file is None:
        return None
    facts = tool_facts(mcp)
    client_ids = _authenticated_client_ids(settings)
    policy = load_policy(
        settings.policy_file,
        tool_names=facts.keys(),
        controller_names=[c.name for c in settings.controllers],
        client_ids=client_ids,
    )
    middleware = PolicyMiddleware(
        policy,
        tools=facts,
        resolve_controller=registry.resolve_name,
        identity_required=client_ids is not None,
        stub_mode=settings.stub_mode,
    )
    mcp.add_middleware(middleware)
    logger.info(
        "per-client policy file enabled",
        extra={
            "policy_file": str(policy.path),
            "default_entry": policy.default is not None,
            "client_entries": len(policy.clients),
        },
    )
    if client_ids is None and policy.clients:
        logger.warning(
            "the policy file has %d clients entries, but this server authenticates no "
            "clients (stdio, or HTTP with auth off), so only the default entry can apply",
            len(policy.clients),
        )
    return middleware


__all__ = [
    "CONTROLLER_FROM_PREVIEW",
    "POLICY_FILE_ENV",
    "POLICY_RULES",
    "ClientPolicy",
    "PolicyEntry",
    "PolicyFileError",
    "PolicyMiddleware",
    "Refusal",
    "ToolFacts",
    "install_policy_middleware",
    "load_policy",
    "tool_facts",
]
