"""Tool-visibility middleware: per-client module scoping and the read-only write gate.

Two filters live here because they are the same shape — decide from a tag the
dispatcher already applied whether this caller may see and call this tool — and
differ only in what they key on. :class:`ScopeMiddleware` keys on the caller's
module allowlist. :class:`WriteGateMiddleware` keys on whether the tool mutates.

Per-client tool scoping (HTTP transport)
----------------------------------------
Every tool registered on the FastMCP instance carries a module tag added
by :func:`mcp_unifi.dispatcher.register_modules` (``"network"``,
``"protect"``, or ``"access"``). Every bearer token in
``MCP_UNIFI_AUTH_TOKENS`` carries an ``allowed_modules`` set parsed by
:meth:`mcp_unifi.config.Settings.auth_client_scopes` — either ``{"*"}``
(full access, the default) or an explicit subset like
``{"network", "protect"}``.

:class:`ScopeMiddleware` bridges the two. On ``tools/list`` it filters
the response so a scoped client sees only tools tagged with a module in
its allowlist. On ``tools/call`` it rejects invocations of any tool the
caller's scope does not cover, so a client can't bypass the filter by
guessing tool names.

Why middleware and not per-tool ``auth=`` checks: adding an ``auth=``
argument to every ``@mcp.tool()`` call site would touch every module.
The middleware pattern keeps the concern in one file, keyed off tags the
dispatcher already applies uniformly.

Read-only write gate (both transports)
--------------------------------------
:class:`WriteGateMiddleware` is installed only when ``MCP_UNIFI_READONLY``
is on. It hides and refuses every tool tagged :data:`MUTATING_TAG`, which
the dispatcher applies from each tool's required
``@audited(..., mutates=...)`` declaration.

Where scoping asks "may *this caller* use this tool", the write gate asks
"is *this server* willing to change anything at all". The second question
has no per-client answer, which is why it keys on a tool property rather
than on the caller's identity and applies on stdio as well as HTTP.

How a refusal reaches the caller
--------------------------------
Both gates answer with the server's normal error envelope
(``{"error": ..., "stub_mode": ...}``, built by :func:`refusal_result`), so a
refusal looks exactly like any other tool failure. ``isError: true`` is not set
here: :class:`mcp_unifi.responses.AdaptiveResponseMiddleware` sets it for every
envelope, and ``server.build_server`` installs both gates inside it so their
refusals pass through it. What tells a refusal apart from a failure is
``denied_by`` in the audit record, which only the operator sees.

Input-validation refusals (both transports)
-------------------------------------------
A third refusal happens below both gates: an argument outside the tool's
input schema (a wrong type, an enum value it does not list, a number past a
bound) is refused by FastMCP before the tool body, and so before
``@audited``, runs. :class:`SchemaRefusalAuditMiddleware` records each one
with ``denied_by="schema"`` and lets the refusal continue to the caller
unchanged. The record's ``error`` names the offending fields and Pydantic's
error types only, never the value: the framework's own message quotes the
input, and a too-long passphrase would otherwise reach the log as written.

Arguments no audit record can hold are refused earlier, outside every gate, by
:class:`UnrecordableArgumentsMiddleware`, also with ``denied_by="schema"``.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any

import pydantic
from fastmcp.exceptions import ValidationError as FastMCPValidationError
from fastmcp.server.middleware.middleware import (
    CallNext,
    Middleware,
    MiddlewareContext,
)
from fastmcp.tools import Tool, ToolResult
from mcp import types as mt

from mcp_unifi import audit, telemetry
from mcp_unifi.audit import controller_label, is_recordable, recordable
from mcp_unifi.modules._audit import tool_mutates
from mcp_unifi.redaction import redact, scrub
from mcp_unifi.responses import dumps_minified
from mcp_unifi.untrusted import neutralize_text, neutralize_untrusted_text

logger = logging.getLogger("mcp_unifi.scoping")

WILDCARD = "*"

#: Tag added by :func:`mcp_unifi.dispatcher.register_modules` to every tool
#: declared ``@audited(..., mutates=True)``. Lives in the same ``tool.tags``
#: set as the module tags, so :func:`_tool_modules` filters it back out before
#: any module-scope comparison.
MUTATING_TAG = "mutating"

#: Values written to :attr:`mcp_unifi.audit.AuditEvent.denied_by` so an
#: operator can tell the two controls apart in one ``jq`` pass. Read-only mode
#: is a property of the server; scope is a property of the caller, and the
#: response to each is different — one is "turn the posture off", the other is
#: "widen this client's token".
DENIED_BY_READONLY = "readonly"
DENIED_BY_SCOPE = "scope"
#: The per-client policy file (``MCP_UNIFI_POLICY_FILE``, ADR 0015). Enforced
#: by :class:`mcp_unifi.policy.PolicyMiddleware`, between scope and read-only.
DENIED_BY_POLICY = "policy"
#: An argument the tool's input schema refused, or one no audit record can
#: hold, before the tool body ran.
DENIED_BY_SCHEMA = "schema"
#: A tool that changes state, refused while the audit log is stalled (#292).
DENIED_BY_AUDIT = "audit"


class ScopeMiddleware(Middleware):
    """Filter tool visibility and invocation by the caller's module scope.

    Args:
        client_scopes: ``{client_id: {module_name, ...}}``. A scope
            containing :data:`WILDCARD` (``"*"``) permits every tool.
            Unknown client_ids fall through to :data:`WILDCARD` behavior,
            because the auth provider validated the token upstream and a
            token with no scope entry means the operator omitted a scope
            (backward compat with the pre-scoping token format).
        stub_mode: Value echoed as ``stub_mode`` in the refusal envelope, so
            a scope denial has the same shape as every other tool error.
    """

    def __init__(self, client_scopes: dict[str, set[str]], *, stub_mode: bool) -> None:
        self._client_scopes = client_scopes
        self._stub_mode = stub_mode
        self._unresolved_logged: set[str] = set()

    async def on_list_tools(
        self,
        context: MiddlewareContext[mt.ListToolsRequest],
        call_next: CallNext[mt.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        tools = await call_next(context)
        allowed = self._allowed_modules_for_current_request()
        if WILDCARD in allowed:
            return tools
        return [t for t in tools if _tool_modules(t) & allowed]

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        allowed = self._allowed_modules_for_current_request()
        if WILDCARD not in allowed:
            tool_name = context.message.name
            tool_modules = await _resolve_tool_modules(context, tool_name)
            if not tool_modules & allowed:
                # Never disclose which modules exist — a scoped client
                # shouldn't be able to enumerate tools it can't see by
                # brute-forcing names and reading the denial message. The
                # audit record is the opposite side of that wall: the
                # operator reading the log is entitled to the detail the
                # caller is not. The same message answers an out-of-scope
                # tool and a name that does not exist, in the same envelope
                # every tool error uses.
                message = f"Tool {tool_name!r} is not available to this client."
                await _record_refusal(
                    context,
                    tool_name=tool_name,
                    denied_by=DENIED_BY_SCOPE,
                    error=(
                        f"{message} Refused by per-client module scoping "
                        f"(MCP_UNIFI_AUTH_TOKENS). No call was made to the controller."
                    ),
                )
                return refusal_result(message, stub_mode=self._stub_mode)
        return await call_next(context)

    def _allowed_modules_for_current_request(self) -> set[str]:
        """Look up the current caller's allowed module set.

        Fails CLOSED when identity is unresolvable. This middleware is only
        installed when scoping is active (see
        ``server._install_scope_middleware``), so an unresolved caller —
        ``get_access_token()`` raised, no token in context, or a
        ``client_id`` not in ``_client_scopes`` — is an anomaly, and a
        wildcard fallback here would silently defeat the boundary. Stdio
        and every-client-wildcard modes short-circuit before this
        middleware is ever added.
        """
        client_id = _current_client_id()
        if client_id is None:
            self._log_unresolved("<no-token>")
            return set()
        allowed = self._client_scopes.get(client_id)
        if allowed is None:
            self._log_unresolved(client_id)
            return set()
        return allowed

    def _log_unresolved(self, key: str) -> None:
        # Once per distinct key so a hostile client cannot spam logs.
        if key in self._unresolved_logged:
            return
        self._unresolved_logged.add(key)
        logger.warning(
            "scope middleware denying request with unresolved client identity",
            extra={"client_id": key},
        )


def _current_client_id() -> str | None:
    try:
        from fastmcp.server.dependencies import get_access_token

        token = get_access_token()
    except Exception:
        return None
    return token.client_id if token is not None else None


def _tool_modules(tool: Tool) -> set[str]:
    """Return a tool's module tags, excluding the non-module write tag."""
    return set(getattr(tool, "tags", None) or set()) - {MUTATING_TAG}


def _tool_is_mutating(tool: Tool) -> bool:
    return MUTATING_TAG in (getattr(tool, "tags", None) or set())


async def _lookup_tool(
    context: MiddlewareContext[mt.CallToolRequestParams], tool_name: str
) -> Tool | None:
    """Return the registered :class:`Tool` for ``tool_name``, or ``None``.

    Uses the request's FastMCP context to look up the registered tool
    without touching internal FastMCP state. ``None`` means "could not be
    resolved" — an unknown name, or a context this middleware cannot read.
    Both callers treat that as a denial, never as a permit.
    """
    fastmcp_ctx = context.fastmcp_context
    if fastmcp_ctx is None:
        return None
    try:
        return await fastmcp_ctx.fastmcp.get_tool(tool_name)
    except Exception:
        return None


async def _resolve_tool_modules(
    context: MiddlewareContext[mt.CallToolRequestParams], tool_name: str
) -> set[str]:
    """Return the module tag set for ``tool_name``, or empty set if unknown."""
    tool = await _lookup_tool(context, tool_name)
    return set() if tool is None else _tool_modules(tool)


def _attempted_args(context: MiddlewareContext[mt.CallToolRequestParams]) -> dict[str, Any]:
    """Return the arguments the caller tried to use, as an audit-shaped dict.

    A non-dict ``arguments`` payload is wrapped rather than dropped: the point
    of a refusal record is what was attempted, and "the caller sent something
    malformed" is itself worth keeping. Never returns the caller's object by
    reference, so scrubbing downstream cannot mutate live request state.
    """
    arguments = getattr(context.message, "arguments", None)
    if isinstance(arguments, dict):
        return dict(arguments)
    if arguments is None:
        return {}
    return {"_arguments": arguments}


async def _record_refusal(
    context: MiddlewareContext[mt.CallToolRequestParams],
    *,
    tool_name: str,
    denied_by: str,
    error: str,
    args: dict[str, Any] | None = None,
) -> None:
    """Write a refused call into the audit log.

    The refusal happens above the ``@audited`` decorator, so nothing else in
    the stack will record it — and a denied mutation attempt is exactly the
    line an operator reviewing an agent wants to find. The record reuses
    :meth:`mcp_unifi.audit.AuditLog.emit`, which means the attempted arguments
    run through the same scrubber as a dispatched call: a refused
    ``create_wlan`` still arrives carrying the caller's passphrase, and the
    audit log is a persistent sink like any other.

    ``latency_ms`` is 0.0 rather than a measured value, because no work was
    done; the gate decided from a tag it already had.

    Failures are swallowed. An audit outage must not convert a clean refusal
    envelope into a transport-level error — the caller would learn less, not
    more, and the control itself would appear to have failed open.
    """
    try:
        if args is None:
            args = _attempted_args(context)
        client_id = _current_client_id()
        # A refused call never reaches ``@audited``, so it would otherwise be
        # invisible in a trace backend while being one of the most interesting
        # things to query there. The span carries ``denied_by`` for the same
        # reason the audit record does (ADR 0006): it is the one field that
        # separates "the server declined" from "something broke". Attempted
        # arguments go to the audit log only, never onto the span.
        with telemetry.tool_span(
            tool_name,
            mutates=tool_mutates(tool_name),
            controller=controller_label(args),
            client_id=client_id,
            denied_by=denied_by,
        ) as span:
            span.set(telemetry.ATTR_OUTCOME, telemetry.OUTCOME_REFUSED)
        await audit.get_audit_log().emit(
            controller=controller_label(args),
            tool=tool_name,
            args=args,
            result=None,
            success=False,
            latency_ms=0.0,
            error=error,
            client_id=client_id,
            denied_by=denied_by,
        )
    except Exception:  # pragma: no cover - defensive only
        logger.exception(
            "failed to record a refused tool call in the audit log",
            extra={"tool": tool_name, "denied_by": denied_by},
        )


class WriteGateMiddleware(Middleware):
    """Hide and refuse every mutating tool while ``MCP_UNIFI_READONLY`` is on.

    Installed only when :attr:`mcp_unifi.config.Settings.readonly` is True, so
    a default deployment pays nothing. When it is installed:

    * ``tools/list`` omits every tool tagged :data:`MUTATING_TAG`, so a model
      is never shown a capability it cannot use.
    * ``tools/call`` refuses those same tools before the call reaches the tool
      body, so a caller that hard-codes a tool name, replays an old manifest,
      or guesses gets nowhere. Hiding alone would be advisory; the call gate is
      the control.

    The refusal is the server's normal error envelope
    (``{"error": ..., "stub_mode": ...}``), not a raised
    :class:`~fastmcp.exceptions.ToolError`. Every tool in this server reports
    failure that way — see the ``resolve_backend`` docstring for the same
    reasoning applied to dispatcher errors — and a caller that already handles
    tool errors should not need a second code path to handle this one.

    Fail-closed by construction: a tool whose tags cannot be resolved is
    refused. The classification itself is enforced upstream at registration
    (:func:`mcp_unifi.dispatcher.register_modules` raises on any unclassified
    tool), so an unresolvable tool here is an anomaly, and the safe reading of
    an anomaly in a write gate is "assume it writes".

    Args:
        stub_mode: Value echoed as ``stub_mode`` in the refusal envelope, so
            the envelope matches what a real tool would have returned.
    """

    def __init__(self, *, stub_mode: bool) -> None:
        self._stub_mode = stub_mode

    async def on_list_tools(
        self,
        context: MiddlewareContext[mt.ListToolsRequest],
        call_next: CallNext[mt.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        tools = await call_next(context)
        return [t for t in tools if not _tool_is_mutating(t)]

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        tool_name = context.message.name
        tool = await _lookup_tool(context, tool_name)
        if tool is None or _tool_is_mutating(tool):
            logger.warning(
                "read-only mode refused a tool call",
                extra={
                    "tool": tool_name,
                    "client_id": _current_client_id(),
                    "resolved": tool is not None,
                },
            )
            message = self._refusal_message(tool_name)
            # The warning above is diagnostic and rotates away with the
            # container logs. The audit record is the evidence surface, and
            # "the agent tried to delete a VLAN and was refused" belongs
            # there — a control that keeps no record of what it denied is
            # only half a control.
            await _record_refusal(
                context,
                tool_name=tool_name,
                denied_by=DENIED_BY_READONLY,
                error=message,
            )
            return refusal_result(message, stub_mode=self._stub_mode)
        return await call_next(context)

    @staticmethod
    def _refusal_message(tool_name: str) -> str:
        return (
            f"{tool_name} changes state and this server is running in "
            f"read-only mode (MCP_UNIFI_READONLY=true). No call was made "
            f"to the controller. Read tools are unaffected."
        )


class AuditStallMiddleware(Middleware):
    """Refuse every tool that changes state while the audit log cannot record it (#292).

    That is while one write to the audit sink has run past the write bound (an
    audit file on a hung mount), or the backlog is full
    (:attr:`mcp_unifi.audit.AuditLog.unavailable`).
    A change made now would reach the controller with no record behind it, so
    it is refused before it gets there, with the same envelope, span and
    audit record as the read-only gate (the record is queued and lands in
    order once the sink recovers). Read tools keep working. The check reads a
    flag and costs nothing while the log is healthy.
    """

    def __init__(self, *, stub_mode: bool) -> None:
        self._stub_mode = stub_mode

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        if not audit.is_unavailable():
            return await call_next(context)
        tool_name = context.message.name
        tool = await _lookup_tool(context, tool_name)
        # As the read-only gate: only a tool known to be a read goes through.
        if tool is not None and not _tool_is_mutating(tool):
            return await call_next(context)
        message = (
            f"{tool_name} changes state and the audit log cannot record it now: a write "
            f"to the audit sink has stalled, or too many records are waiting. No call "
            f"was made to the controller. Read tools are unaffected; retry once the "
            f"audit sink recovers (/health shows audit.stalled and audit.backlog)."
        )
        logger.error(
            "audit log stalled: refused a tool that changes state",
            extra={"tool": tool_name, "client_id": _current_client_id()},
        )
        await _record_refusal(
            context, tool_name=tool_name, denied_by=DENIED_BY_AUDIT, error=message
        )
        return refusal_result(message, stub_mode=self._stub_mode)


class UnrecordableArgumentsMiddleware(Middleware):
    """Refuse a call whose arguments no audit record can hold, before anything runs.

    That is an argument nested past :data:`mcp_unifi.audit.MAX_RECORD_DEPTH`,
    an integer too long to write, or ``NaN``, ``Infinity`` or a number that
    overflows to it (see :func:`mcp_unifi.audit.is_recordable`). Registered
    outside every gate, so the record of a call any of them refuses is covered
    too. The message names neither the tool nor the argument: a scoped client
    learns nothing about a tool it cannot see. The record keeps every other
    argument.
    """

    def __init__(self, *, stub_mode: bool) -> None:
        self._stub_mode = stub_mode

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        attempted = _attempted_args(context)
        if is_recordable(attempted):
            return await call_next(context)
        message = (
            "The audit log cannot record these arguments: a value is nested more than "
            f"{audit.MAX_RECORD_DEPTH} levels deep, or is a number that is too long or not "
            "finite (NaN, Infinity). The tool did not run and no call was made to the "
            "controller."
        )
        await _record_refusal(
            context,
            tool_name=context.message.name,
            denied_by=DENIED_BY_SCHEMA,
            error=message,
            args=neutralize_untrusted_text(scrub(recordable(attempted))),
        )
        return refusal_result(message, stub_mode=self._stub_mode)


class SchemaRefusalAuditMiddleware(Middleware):
    """Record every call the tool's input schema refused, then let it fail as before.

    Registered innermost, beside the tool, so it sees exactly the calls that
    got past the read-only and scope gates (each of which records its own
    refusal and never reaches the tool) and were then refused on their
    arguments. The exception is re-raised untouched: the caller gets the same
    ``isError`` result it got before this middleware existed.

    Only argument validation is recorded: a FastMCP ``ValidationError`` whose
    cause is a Pydantic error for the ``call[<tool>]`` model. Anything else
    (an unknown tool, an error inside a tool body, which ``@audited`` already
    recorded) passes through without a second record.
    """

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        try:
            return await call_next(context)
        except FastMCPValidationError as exc:
            cause = exc.__cause__
            if isinstance(cause, pydantic.ValidationError) and (
                cause.title == f"call[{context.message.name}]"
            ):
                await record_schema_refusal(context, cause)
            raise


async def record_schema_refusal(
    context: MiddlewareContext[mt.CallToolRequestParams], cause: pydantic.ValidationError
) -> None:
    """Write one ``denied_by="schema"`` record for a call its input schema refused.

    Used by :class:`SchemaRefusalAuditMiddleware` and by the approval gate,
    which checks the arguments before it asks anyone (ADR 0014) and so
    refuses a call that never reaches the middleware above.
    """
    attempted = _attempted_args(context)
    try:
        # Bounded and cleaned like any controller text: a refusal is often a
        # value that was too long to accept, and the record must not become
        # the place it is stored whole. Scrubbed first: a key inside a text
        # is found by the line it starts, and cleaning joins the lines.
        args = neutralize_untrusted_text(scrub(attempted))
    except RecursionError:
        # Nesting deep enough to exhaust the cleaner: record the refusal
        # with a note in that argument's place rather than lose it to the error.
        args = {
            **neutralize_untrusted_text(scrub(recordable(attempted))),
            "_arguments": "not recorded: nested too deeply",
        }
    await _record_refusal(
        context,
        tool_name=context.message.name,
        denied_by=DENIED_BY_SCHEMA,
        error=schema_refusal_message(cause),
        args=args,
    )


#: Longest location segment a schema-refusal record keeps. Segments are
#: argument names, item indexes and nested keys; an unknown argument or an
#: extra key inside an item is named by the caller, so it is cut here.
MAX_LOC_PART_CHARS = 64

#: Most field errors listed in one schema-refusal record.
MAX_LOC_ERRORS = 20


def _loc_part(part: object) -> str:
    """One location segment, cleaned like controller text and cut to a short label."""
    text = neutralize_text(str(part))
    if len(text) > MAX_LOC_PART_CHARS:
        text = text[: MAX_LOC_PART_CHARS - 1] + "\u2026"
    return text


def schema_refusal_message(exc: pydantic.ValidationError) -> str:
    """The audit ``error`` for a schema refusal: field locations and error types only.

    Pydantic's own message quotes each rejected input (``input_value=...``),
    so it is never used here. ``include_input=False`` keeps the value out of
    the structured errors too, and the remaining fields go through
    :func:`redact` before they are formatted.

    The locations are not trusted either: an unknown argument or an extra key
    inside an ``update_clients`` item is a name the caller chose. Each segment
    is cleaned and cut to :data:`MAX_LOC_PART_CHARS`, at most
    :data:`MAX_LOC_ERRORS` errors are listed, and the finished message goes
    through the same sanitiser as every other record string (ADR 0013).
    """
    errors = exc.errors(include_input=False, include_url=False, include_context=False)
    problems: list[str] = []
    for error in errors[:MAX_LOC_ERRORS]:
        loc = [_loc_part(part) for part in error.get("loc", ())]
        entry = redact({"loc": loc, "type": _loc_part(error.get("type"))})
        location = ".".join(entry["loc"]) or "(arguments)"
        problems.append(f"{location}: {entry['type']}")
    if len(errors) > MAX_LOC_ERRORS:
        problems.append(f"and {len(errors) - MAX_LOC_ERRORS} more")
    detail = "; ".join(problems) or "invalid arguments"
    return neutralize_text(
        f"Refused by input validation ({detail}). The tool did not run and no call "
        "was made to the controller."
    )


def refusal_result(message: str, *, stub_mode: bool) -> ToolResult:
    """Build a refusal as the server's standard error envelope.

    Deliberately leaves ``is_error`` unset: the response middleware sets it
    for every envelope (see the module docstring), so there is one place that
    decides it rather than one per gate.
    """
    payload = dumps_minified({"error": message, "stub_mode": stub_mode})
    return ToolResult(content=[mt.TextContent(type="text", text=payload)])


__all__ = [
    "DENIED_BY_AUDIT",
    "DENIED_BY_POLICY",
    "DENIED_BY_READONLY",
    "DENIED_BY_SCHEMA",
    "DENIED_BY_SCOPE",
    "MUTATING_TAG",
    "WILDCARD",
    "AuditStallMiddleware",
    "SchemaRefusalAuditMiddleware",
    "ScopeMiddleware",
    "UnrecordableArgumentsMiddleware",
    "WriteGateMiddleware",
    "record_schema_refusal",
    "refusal_result",
    "schema_refusal_message",
]
