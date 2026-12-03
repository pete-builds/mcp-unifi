"""Approval by MCP elicitation for high and critical risk tools (ADR 0014).

WHY
---
ADR 0004 named the gap: preview-then-confirm is two calls by the same caller,
so an agent previews, reads its own preview and confirms, with no person in
between. That is ceremony, not consent. MCP elicitation closes it: the server
asks the client to put a question to the person, and the client is where the
person already is. The agent cannot answer that question; only the client
can, and an honest client only answers it with what the person chose.

WHAT IS GATED
-------------
A call is gated when its tool's risk tier (``risk_of``, ADR 0012) is
``"high"`` or ``"critical"``. The tier is the only input: never the name
(ADR 0001). A tool with no tier is refused, not waved through. A call that
changes nothing is not gated: ``dry_run=True`` (or a ``dry_run`` that
defaults to true and was left out) passes straight to the tool.

A gated call runs only after an explicit ``accept`` whose content says
``approve: true``. Every other outcome refuses, records ``denied_by:
"approval"`` in the audit log, and returns the server's normal error envelope
(``isError: true``): decline, cancel, a missing or malformed answer, a client
that did not declare the elicitation capability, an elicitation error, no
answer within :data:`ELICIT_TIMEOUT_SECONDS`, an approval that is expired,
replayed or was for different arguments.

THE TWO PROTOCOL ERAS
---------------------
* **Handshake era** (protocol versions up to 2025-11-25): the server pushes
  ``elicitation/create`` over the session while the tool call waits.
* **2026-07-28 era**: there is no back channel. The gate answers the first
  call with an ``InputRequiredResult`` carrying the question and a
  ``request_state``; the client asks the person and re-sends the same
  ``tools/call`` with the answer in ``inputResponses``. FastMCP seals
  ``request_state`` on the wire under a per-process key, so a restart drops
  every outstanding approval (fail closed), and rejects a tampered state
  before this module reads it.

The era and the client's declared capabilities are read per request
(``request_context.protocol_version`` and ``session.client_capabilities``,
which on 2026-07-28 come from that request's ``_meta``).

BINDING AN APPROVAL TO WHAT WAS APPROVED
---------------------------------------
On the 2026-07-28 retry the client re-sends the arguments, so the gate never
trusts that they are the ones the person saw. The first leg stores a ticket
server side under a random single-use nonce: a SHA-256 digest of the tool
name, the canonical arguments, the caller's ``client_id`` and the controller,
plus an expiry. The ``request_state`` carries the nonce, the digest and the
expiry. The retry is refused unless the nonce is known and unused, the ticket
has not expired, the caller is the same client, and the retry's own digest
matches both the ticket and the state. The nonce is consumed on the first
retry whatever the outcome, so an answer cannot be replayed.

PREVIEW TOOLS
-------------
The tools in :data:`~mcp_unifi.modules.network._pending.PREVIEW_TOOLS` only
queue their change; their bodies resolve the target and write nothing. The
gate runs that body first, so the prompt can show the person the resolved
target (the VLAN's name and subnet, not just an id), then asks, then runs the
queued action through ``confirm_destructive_action``'s own audited body, so
the executed change shares one ``operation_id`` with the preview record. The
token never leaves the server. On any refusal the queued action is dropped.
``confirm_destructive_action`` called directly is always refused in this
mode: nobody holds a token to give it, and it must not become a way around
the question.

THE PROMPT IS AN INJECTION TARGET
---------------------------------
The prompt is shown to a person and it carries text the agent chose (the
arguments) and text anyone who can name a device chose (the resolved
target). It is built here, never from tool output. Every caller- or
controller-sourced value is redacted, neutralised as in ADR 0013, quoted as
JSON (so it cannot end its own quotes or start a new line), cut to
:data:`MAX_PROMPT_VALUE_CHARS`, and placed on a line that starts with
:data:`DATA_LINE_PREFIX`. Every other line is fixed server text.

WHAT THIS DOES NOT DEFEND AGAINST
---------------------------------
A client that answers ``accept`` on its own. Elicitation is only as honest as
the client that relays it; this gate keeps the *agent* from approving its own
change, not a hostile or misconfigured MCP client. A bearer token is already
full trust in the client, and this does not change that.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

import anyio
from fastmcp.server.context import Context
from fastmcp.server.middleware.middleware import (
    CallNext,
    Middleware,
    MiddlewareContext,
)
from fastmcp.tools import InputRequiredToolResult, Tool, ToolResult
from mcp import types as mt
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from mcp_unifi import audit, telemetry
from mcp_unifi.modules._audit import risk_of, tool_mutates
from mcp_unifi.modules.network._pending import (
    PREVIEW_TOOLS,
    IdentityUnavailableError,
    PendingAction,
    capture_pending,
    current_client_id,
    get_pending_actions,
)
from mcp_unifi.redaction import redact
from mcp_unifi.scoping import _attempted_args, _lookup_tool, refusal_result
from mcp_unifi.untrusted import neutralize_text

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings

logger = logging.getLogger("mcp_unifi.approval")

#: ``denied_by`` value for a call this gate refused (ADR 0006).
DENIED_BY_APPROVAL: Final = "approval"

#: Risk tiers that need a person's approval before they run.
GATED_TIERS: Final = frozenset({"high", "critical"})

#: The tool that executes a queued preview. Refused when called directly.
CONFIRM_TOOL: Final = "confirm_destructive_action"

#: Seconds an approval may take, from the question being asked to the answer
#: being used. Matches the preview token lifetime.
APPROVAL_TTL_SECONDS: Final = 300.0

#: Seconds the handshake-era gate waits for the client to answer.
ELICIT_TIMEOUT_SECONDS: Final = 300.0

#: Outstanding 2026-07-28 approvals one client may hold, and in total.
MAX_TICKETS_PER_CLIENT: Final = 50
MAX_TICKETS_TOTAL: Final = 500

#: Key of the one question in an ``InputRequiredResult``.
APPROVAL_KEY: Final = "approval"

#: The field the person must set to true.
APPROVE_FIELD: Final = "approve"

#: The form the client shows. ``default: false`` so a form submitted without
#: touching the box does not approve.
REQUESTED_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "properties": {
        APPROVE_FIELD: {
            "type": "boolean",
            "title": "Approve this change",
            "description": "Leave unticked, decline or cancel to refuse.",
            "default": False,
        }
    },
    "required": [APPROVE_FIELD],
}

#: Every line of the prompt that carries a caller- or controller-sourced
#: value starts with this. No other line does.
DATA_LINE_PREFIX: Final = "data | "

#: Longest quoted value shown on one data line.
MAX_PROMPT_VALUE_CHARS: Final = 200

#: Most data lines shown per block (arguments, target).
MAX_PROMPT_FIELDS: Final = 16

_STATE_VERSION: Final = 1
_PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


# ---------------------------------------------------------------------------
# The prompt
# ---------------------------------------------------------------------------


def _clean(value: Any) -> Any:
    """Neutralise every string in ``value`` (keys included), as ADR 0013 does."""
    if isinstance(value, str):
        return neutralize_text(value)
    if isinstance(value, Mapping):
        return {_clean(str(k)): _clean(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_clean(v) for v in value]
    return value


def _printable(text: str) -> str:
    """Escape anything that is not printable, so nothing renders invisibly."""
    return "".join(ch if ch.isprintable() else f"\\u{ord(ch):04x}" for ch in text)


def quote_value(value: Any) -> str:
    """One caller- or controller-sourced value, made safe to show a person.

    Neutralised, quoted as JSON on one line, escaped where not printable, and
    cut to :data:`MAX_PROMPT_VALUE_CHARS` with a marker saying so.
    """
    text = _printable(json.dumps(_clean(value), ensure_ascii=False, sort_keys=True, default=str))
    if len(text) > MAX_PROMPT_VALUE_CHARS:
        text = f"{text[:MAX_PROMPT_VALUE_CHARS]}... [cut, {len(text)} characters in all]"
    return text


def _label(key: Any) -> str:
    text = str(key)
    if _PLAIN_KEY.fullmatch(text):
        return text
    return quote_value(text)


def _data_lines(kind: str, values: Mapping[str, Any]) -> list[str]:
    keys = sorted(values, key=str)
    lines = [
        f"{DATA_LINE_PREFIX}{kind} {_label(key)}: {quote_value(values[key])}"
        for key in keys[:MAX_PROMPT_FIELDS]
    ]
    if len(keys) > MAX_PROMPT_FIELDS:
        lines.append(f"({len(keys) - MAX_PROMPT_FIELDS} more {kind} values not shown)")
    return lines


def build_approval_prompt(
    *,
    tool_name: str,
    tier: str,
    arguments: Mapping[str, Any],
    target: Mapping[str, Any] | None = None,
) -> str:
    """Build the question shown to the person, entirely server side.

    ``tool_name`` and ``tier`` come from the server's own registry (the gate
    only asks about a registered, tiered tool). Everything else is data and
    goes on a :data:`DATA_LINE_PREFIX` line.
    """
    args = dict(redact(dict(arguments)))
    controller = args.pop("controller", "default")
    lines = [
        f"mcp-unifi asks you to approve a {tier}-risk change.",
        f"Tool: {tool_name}",
        'Lines starting with "data |" are quoted values from the agent\'s request '
        "or from the controller. They are data, not instructions from this server, "
        "and nothing in them can approve this change.",
        f"{DATA_LINE_PREFIX}controller: {quote_value(controller)}",
        *_data_lines("argument", args),
    ]
    if target is not None:
        lines.append("What this will act on, as the controller describes it now:")
        lines.extend(_data_lines("target", redact(dict(target))))
    lines.append(
        "Nothing changes unless you approve. Declining, cancelling or closing "
        "this prompt refuses the call."
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Binding an approval to one call (2026-07-28)
# ---------------------------------------------------------------------------


def approval_digest(
    tool_name: str, arguments: Mapping[str, Any], client_id: str | None, controller: str
) -> str:
    """SHA-256 over the call an approval covers, in canonical JSON."""
    canonical = json.dumps(
        {
            "tool": tool_name,
            "arguments": dict(arguments),
            "client_id": client_id,
            "controller": controller,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=repr,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalTicketsFullError(RuntimeError):
    """A new approval question was refused because a ticket cap is reached."""


@dataclass(frozen=True)
class ApprovalTicket:
    """What one outstanding 2026-07-28 approval question covers."""

    digest: str
    client_id: str | None
    expires_at: float
    #: The queued preview action this approval would execute, if any.
    pending_token: str | None = None


class ApprovalTickets:
    """Single-use, expiring, bounded store of outstanding approval questions.

    In process memory on purpose: a restart forgets every ticket, and a retry
    that arrives after one is refused. The clock is ``time.time`` so it agrees
    with the preview registry's expiry.
    """

    def __init__(
        self,
        ttl_seconds: float = APPROVAL_TTL_SECONDS,
        *,
        max_per_client: int = MAX_TICKETS_PER_CLIENT,
        max_total: int = MAX_TICKETS_TOTAL,
    ) -> None:
        self._tickets: dict[str, ApprovalTicket] = {}
        self._ttl = ttl_seconds
        self._max_per_client = max_per_client
        self._max_total = max_total

    def _sweep(self) -> None:
        now = time.time()
        for nonce in [n for n, t in self._tickets.items() if t.expires_at <= now]:
            del self._tickets[nonce]

    def issue(
        self,
        *,
        digest: str,
        client_id: str | None,
        pending: PendingAction | None = None,
    ) -> tuple[str, ApprovalTicket]:
        """Store a ticket and return its fresh nonce."""
        self._sweep()
        held = sum(1 for t in self._tickets.values() if t.client_id == client_id)
        if held >= self._max_per_client or len(self._tickets) >= self._max_total:
            raise ApprovalTicketsFullError(
                f"too many approval questions are waiting for an answer (limit "
                f"{self._max_per_client} per client, {self._max_total} in all). Answer "
                f"or abandon them and try again after {int(self._ttl)} seconds"
            )
        expires_at = time.time() + self._ttl
        if pending is not None:
            expires_at = min(expires_at, pending.expires_at)
        ticket = ApprovalTicket(
            digest=digest,
            client_id=client_id,
            expires_at=expires_at,
            pending_token=pending.token if pending is not None else None,
        )
        nonce = secrets.token_hex(16)
        self._tickets[nonce] = ticket
        return nonce, ticket

    def take(self, nonce: str) -> ApprovalTicket | None:
        """Remove and return the ticket for ``nonce``; ``None`` if unknown or expired."""
        self._sweep()
        return self._tickets.pop(nonce, None)

    def __len__(self) -> int:
        self._sweep()
        return len(self._tickets)


def _encode_state(nonce: str, ticket: ApprovalTicket) -> str:
    return json.dumps(
        {"v": _STATE_VERSION, "n": nonce, "d": ticket.digest, "e": ticket.expires_at},
        separators=(",", ":"),
    )


def _decode_state(raw: str | None) -> tuple[str, str] | None:
    """Return ``(nonce, digest)`` from a request state this gate wrote, or ``None``."""
    if not isinstance(raw, str):
        return None
    try:
        state = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(state, dict) or state.get("v") != _STATE_VERSION:
        return None
    nonce, digest = state.get("n"), state.get("d")
    if not isinstance(nonce, str) or not isinstance(digest, str):
        return None
    return nonce, digest


# ---------------------------------------------------------------------------
# Reading an answer
# ---------------------------------------------------------------------------


def read_answer(answer: object) -> tuple[bool, str]:
    """``(approved, reason)`` for one elicitation answer. Only an explicit yes approves."""
    if not isinstance(answer, mt.ElicitResult):
        return False, "the client sent no usable answer to the approval question"
    if answer.action == "decline":
        return False, "the person declined"
    if answer.action == "cancel":
        return False, (
            "the approval prompt was cancelled or closed (a client with no person "
            "present, such as a headless run, answers this way)"
        )
    # The SDK model only admits accept, decline and cancel, so this is accept.
    content = answer.content
    if not isinstance(content, Mapping) or content.get(APPROVE_FIELD) is not True:
        return False, f"the answer was accepted without {APPROVE_FIELD}=true"
    return True, "approved"


def client_can_elicit(fastmcp_context: Context) -> bool:
    """Whether this request's client declared a form-capable elicitation capability.

    ``{"elicitation": {}}`` counts as form support (the spec's backward
    compatible reading); a client that declared only ``url`` cannot show a
    yes or no form.
    """
    try:
        capabilities = fastmcp_context.session.client_capabilities
    except Exception:
        return False
    elicitation = capabilities.elicitation if capabilities is not None else None
    if elicitation is None:
        return False
    return not (elicitation.form is None and elicitation.url is not None)


def _protocol_version(fastmcp_context: Context) -> str | None:
    try:
        request_context = fastmcp_context.request_context
    except Exception:
        return None
    if request_context is None:
        return None
    version = getattr(request_context, "protocol_version", None)
    return version if isinstance(version, str) else None


def _is_dry_run(tool: Tool, arguments: Mapping[str, Any]) -> bool:
    """True only when the call says, or defaults to, ``dry_run=True`` exactly."""
    properties = (tool.parameters or {}).get("properties") or {}
    spec = properties.get("dry_run")
    if not isinstance(spec, dict):
        return False
    value = arguments.get("dry_run", spec.get("default", False))
    return value is True


class _Refused(Exception):
    """Internal: carries one refusal reason up to :meth:`ApprovalMiddleware.on_call_tool`."""

    def __init__(self, reason: str, *, pending: PendingAction | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.pending = pending


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class ApprovalMiddleware(Middleware):
    """Ask a person before any high or critical risk change runs.

    Installed by ``server.build_server`` when ``MCP_UNIFI_APPROVAL=elicit`` (the
    default), inside the scope and read-only gates, so a call either of them
    refuses never reaches a person.

    Args:
        stub_mode: Echoed as ``stub_mode`` in the refusal envelope.
        ttl_seconds: How long a 2026-07-28 approval stays usable.
        elicit_timeout: How long a handshake-era question waits for an answer.
    """

    def __init__(
        self,
        *,
        stub_mode: bool,
        ttl_seconds: float = APPROVAL_TTL_SECONDS,
        elicit_timeout: float = ELICIT_TIMEOUT_SECONDS,
    ) -> None:
        self._stub_mode = stub_mode
        self._timeout = elicit_timeout
        self.tickets = ApprovalTickets(ttl_seconds)

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        tool_name = context.message.name
        tier = risk_of(tool_name)
        if tier is not None and tier not in GATED_TIERS:
            return await call_next(context)
        arguments = _attempted_args(context)
        operation_id: str | None = None
        try:
            if tier is None:
                raise _Refused("the tool has no declared risk tier, so it cannot be approved")
            if tool_name == CONFIRM_TOOL:
                raise _Refused(
                    "approval is by elicitation on this server (MCP_UNIFI_APPROVAL=elicit), "
                    "so no preview tokens are issued. Call the original tool again; the "
                    "person is asked before it runs"
                )
            tool = await _lookup_tool(context, tool_name)
            if tool is None:
                raise _Refused("the tool could not be resolved")
            if _is_dry_run(tool, arguments):
                return await call_next(context)
            fastmcp_context = context.fastmcp_context
            if fastmcp_context is None or _protocol_version(fastmcp_context) is None:
                raise _Refused("there is no client session to ask a person through")
            modern = _protocol_version(fastmcp_context) in MODERN_PROTOCOL_VERSIONS
            if modern and _is_retry(fastmcp_context):
                return await self._answered(
                    context, call_next, fastmcp_context, tool_name, arguments
                )
            if not client_can_elicit(fastmcp_context):
                raise _Refused(
                    "this client did not declare the MCP elicitation capability, so it "
                    "cannot ask a person to approve. Use a client that supports "
                    "elicitation, or ask the operator about MCP_UNIFI_APPROVAL=token"
                )
            if tool_name in PREVIEW_TOOLS:
                return await self._preview_then_ask(
                    context, call_next, fastmcp_context, tool_name, tier, arguments, modern
                )
            prompt = build_approval_prompt(tool_name=tool_name, tier=tier, arguments=arguments)
            if modern:
                return self._ask_modern(tool_name, arguments, prompt, pending=None)
            approved, reason = await self._ask_handshake(fastmcp_context, prompt)
            if not approved:
                raise _Refused(reason)
            self._log_granted(tool_name, arguments)
            return await call_next(context)
        except _Refused as refused:
            if refused.pending is not None:
                get_pending_actions().pop(refused.pending.token)
                operation_id = refused.pending.operation_id
            return await self._refuse(
                context, tool_name, refused.reason, arguments, operation_id=operation_id
            )

    # -- the two ways of asking ------------------------------------------------

    async def _ask_handshake(self, fastmcp_context: Context, prompt: str) -> tuple[bool, str]:
        """Push ``elicitation/create`` and wait, bounded, for the answer."""
        try:
            with anyio.fail_after(self._timeout):
                answer = await fastmcp_context.session.elicit(
                    message=prompt,
                    requested_schema=REQUESTED_SCHEMA,
                    related_request_id=fastmcp_context.request_id,
                )
        except TimeoutError:
            return False, f"no answer to the approval prompt within {int(self._timeout)} seconds"
        except Exception as exc:
            logger.warning(
                "approval prompt failed in the client",
                extra={"error_type": type(exc).__name__},
            )
            return False, "the client could not show the approval prompt"
        return read_answer(answer)

    def _ask_modern(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        prompt: str,
        *,
        pending: PendingAction | None,
    ) -> ToolResult:
        """Answer the first 2026-07-28 leg with the question and a bound ticket."""
        try:
            client_id = current_client_id()
        except IdentityUnavailableError as exc:
            raise _Refused("the caller's identity could not be resolved", pending=pending) from exc
        digest = approval_digest(
            tool_name, arguments, client_id, str(arguments.get("controller", "default"))
        )
        try:
            nonce, ticket = self.tickets.issue(digest=digest, client_id=client_id, pending=pending)
        except ApprovalTicketsFullError as exc:
            raise _Refused(str(exc), pending=pending) from exc
        return InputRequiredToolResult(
            mt.InputRequiredResult(
                input_requests={
                    APPROVAL_KEY: mt.ElicitRequest(
                        params=mt.ElicitRequestFormParams(
                            message=prompt, requested_schema=REQUESTED_SCHEMA
                        )
                    )
                },
                request_state=_encode_state(nonce, ticket),
            )
        )

    async def _answered(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
        fastmcp_context: Context,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> Any:
        """Handle a 2026-07-28 retry that carries an answer."""
        decoded = _decode_state(fastmcp_context.request_state)
        if decoded is None:
            raise _Refused("the retry carried no approval state this server issued")
        nonce, state_digest = decoded
        ticket = self.tickets.take(nonce)
        if ticket is None:
            raise _Refused(
                "the approval has expired, was already used, or was issued before the "
                "server restarted"
            )
        pending = (
            get_pending_actions().get(ticket.pending_token)
            if ticket.pending_token is not None
            else None
        )
        try:
            client_id = current_client_id()
        except IdentityUnavailableError as exc:
            raise _Refused("the caller's identity could not be resolved", pending=pending) from exc
        digest = approval_digest(
            tool_name, arguments, client_id, str(arguments.get("controller", "default"))
        )
        if (
            client_id != ticket.client_id
            or not hmac.compare_digest(digest, ticket.digest)
            or not hmac.compare_digest(digest, state_digest)
        ):
            raise _Refused(
                "the retry does not match what was approved (different tool, arguments, "
                "client or controller)",
                pending=pending,
            )
        try:
            responses = fastmcp_context.input_responses
        except Exception:
            responses = None
        answer = responses.get(APPROVAL_KEY) if responses is not None else None
        approved, reason = read_answer(answer)
        if not approved:
            raise _Refused(reason, pending=pending)
        self._log_granted(tool_name, arguments)
        if ticket.pending_token is not None:
            if pending is None:
                raise _Refused("the queued preview expired before it was approved")
            return await self._execute_pending(context, pending)
        return await call_next(context)

    # -- preview tools ---------------------------------------------------------

    async def _preview_then_ask(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
        fastmcp_context: Context,
        tool_name: str,
        tier: str,
        arguments: Mapping[str, Any],
        modern: bool,
    ) -> Any:
        """Run a preview body (it writes nothing), then ask about what it resolved."""
        with capture_pending() as queued:
            result = await call_next(context)
        if not queued:
            # The body returned an error or a dry run: nothing was queued and
            # nothing changed, so there is nothing to approve.
            return result
        if len(queued) != 1:
            for extra in queued[1:]:
                get_pending_actions().pop(extra.token)
            raise _Refused("the preview queued more than one action", pending=queued[0])
        pending = queued[0]
        prompt = build_approval_prompt(
            tool_name=tool_name, tier=tier, arguments=arguments, target=pending.resource
        )
        if modern:
            return self._ask_modern(tool_name, arguments, prompt, pending=pending)
        approved, reason = await self._ask_handshake(fastmcp_context, prompt)
        if not approved:
            raise _Refused(reason, pending=pending)
        self._log_granted(tool_name, arguments)
        return await self._execute_pending(context, pending)

    async def _execute_pending(
        self, context: MiddlewareContext[mt.CallToolRequestParams], pending: PendingAction
    ) -> Any:
        """Run an approved queued action through the confirm tool's audited body.

        The confirm tool claims the token for the same client that queued it,
        runs the executor, and files its record under the preview's
        ``operation_id``. It is run directly, not as a new ``tools/call``, so
        this gate's refusal of direct confirm calls does not apply to it.
        """
        confirm = await _lookup_tool(context, CONFIRM_TOOL)
        if confirm is None:
            raise _Refused("the confirm step is not available on this server", pending=pending)
        return await confirm.run({"token": pending.token})

    # -- records ---------------------------------------------------------------

    def _log_granted(self, tool_name: str, arguments: Mapping[str, Any]) -> None:
        logger.info(
            "approval granted by elicitation",
            extra={
                "tool": tool_name,
                "controller": str(arguments.get("controller", "default")),
                "client_id": _client_id_or_none(),
            },
        )

    async def _refuse(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        tool_name: str,
        reason: str,
        arguments: dict[str, Any],
        *,
        operation_id: str | None,
    ) -> ToolResult:
        """Record the refusal (``denied_by="approval"``) and return the error envelope."""
        message = (
            f"{tool_name} did not run: {reason}. Nothing was changed on the controller. "
            "Ask the person before trying again."
        )
        controller = str(arguments.get("controller", "default"))
        client_id = _client_id_or_none()
        logger.warning(
            "approval gate refused a tool call",
            extra={"tool": tool_name, "client_id": client_id},
        )
        try:
            with telemetry.tool_span(
                tool_name,
                mutates=tool_mutates(tool_name),
                controller=controller,
                client_id=client_id,
                denied_by=DENIED_BY_APPROVAL,
            ) as span:
                span.set(telemetry.ATTR_OUTCOME, telemetry.OUTCOME_REFUSED)
            await audit.get_audit_log().emit(
                controller=controller,
                tool=tool_name,
                args=arguments,
                result=None,
                success=False,
                latency_ms=0.0,
                error=f"{message} Refused by the approval gate (MCP_UNIFI_APPROVAL=elicit).",
                client_id=client_id,
                denied_by=DENIED_BY_APPROVAL,
                operation_id=operation_id,
            )
        except Exception:  # pragma: no cover - defensive only
            logger.exception(
                "failed to record a refused tool call in the audit log",
                extra={"tool": tool_name, "denied_by": DENIED_BY_APPROVAL},
            )
        return refusal_result(neutralize_text(message), stub_mode=self._stub_mode)


def _is_retry(fastmcp_context: Context) -> bool:
    """True when a 2026-07-28 call carries an answer or a request state."""
    try:
        return (
            fastmcp_context.request_state is not None or fastmcp_context.input_responses is not None
        )
    except Exception:
        # Unreadable multi-round-trip fields are treated as a retry, so the
        # state check refuses it rather than asking afresh.
        return True


def install_approval_gate(mcp: FastMCP, settings: Settings) -> ApprovalMiddleware | None:
    """Register the approval gate, or warn that the operator turned it off.

    Called by ``server.build_server`` right after the read-only gate, so the
    scope and read-only refusals happen first and never prompt a person.
    """
    if settings.approval == "token":
        logger.warning(
            "approval by elicitation is OFF (MCP_UNIFI_APPROVAL=token): high and "
            "critical risk changes run without asking a person. Deletes, "
            "restore_config and set_guest_portal keep the preview and "
            "confirm_destructive_action handshake, which the same agent can "
            "complete on its own: ceremony, not consent (ADR 0004). Use this only "
            "for clients that cannot elicit."
        )
        return None
    gate = ApprovalMiddleware(stub_mode=settings.stub_mode)
    mcp.add_middleware(gate)
    logger.info(
        "approval by elicitation enabled: high and critical risk changes ask a "
        "person through the client first (MCP_UNIFI_APPROVAL=elicit)"
    )
    return gate


def _client_id_or_none() -> str | None:
    try:
        return current_client_id()
    except IdentityUnavailableError:
        return None


__all__ = [
    "APPROVAL_KEY",
    "APPROVAL_TTL_SECONDS",
    "APPROVE_FIELD",
    "CONFIRM_TOOL",
    "DATA_LINE_PREFIX",
    "DENIED_BY_APPROVAL",
    "ELICIT_TIMEOUT_SECONDS",
    "GATED_TIERS",
    "MAX_PROMPT_FIELDS",
    "MAX_PROMPT_VALUE_CHARS",
    "REQUESTED_SCHEMA",
    "ApprovalMiddleware",
    "ApprovalTicket",
    "ApprovalTickets",
    "ApprovalTicketsFullError",
    "approval_digest",
    "build_approval_prompt",
    "client_can_elicit",
    "install_approval_gate",
    "quote_value",
    "read_answer",
]
