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
JSON (so it cannot end its own quotes or start a new line), and placed on
lines that start with :data:`DATA_LINE_PREFIX`. Every other line is fixed
server text. Nothing is cut: a long value continues on further data lines,
and a prompt too big to show whole (:data:`MAX_PROMPT_CHARS`,
:data:`MAX_PROMPT_FIELDS`) is refused rather than asked with part of the
change hidden. The controller line names the controller the call resolves to,
through the same registry the tool uses, not the alias the agent typed.

BEFORE ANYONE IS ASKED
----------------------
A call that names no registered tool falls through to FastMCP's own unknown
tool error. A call whose arguments the tool's input schema refuses gets the
normal schema refusal (``denied_by="schema"``, recorded once) and nobody is
asked: a person is never shown a change that could not run.

WHAT THIS DOES NOT DEFEND AGAINST
---------------------------------
A client that answers ``accept`` on its own. Elicitation is only as honest as
the client that relays it; this gate keeps the *agent* from approving its own
change, not a hostile or misconfigured MCP client. A bearer token is already
full trust in the client, and this does not change that.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import json
import logging
import re
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, get_type_hints

import anyio
import pydantic
from fastmcp.exceptions import ValidationError as FastMCPValidationError
from fastmcp.server.context import Context
from fastmcp.server.dependencies import without_injected_parameters
from fastmcp.server.middleware.middleware import (
    CallNext,
    Middleware,
    MiddlewareContext,
)
from fastmcp.tools import FunctionTool, InputRequiredToolResult, Tool, ToolResult
from fastmcp.tools.function_tool import _strict_input_validation, _validate_input
from mcp import types as mt
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import TypeAdapter

from mcp_unifi import audit, telemetry
from mcp_unifi.dispatcher import ControllerRegistry, UnknownControllerError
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
from mcp_unifi.scoping import (
    _attempted_args,
    _lookup_tool,
    record_schema_refusal,
    refusal_result,
)
from mcp_unifi.untrusted import MAX_TEXT_CHARS, TextChanges, neutralize_text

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

#: Longest piece of one quoted value on one data line. A longer value
#: continues on further data lines; it is never cut.
MAX_PROMPT_CHUNK_CHARS: Final = 160

#: Most values in one block (arguments, target). At or above the parameter
#: count of the widest high or critical tool (``tests/test_approval.py`` pins
#: that), so every argument of a schema-valid call fits. A block over it
#: refuses the call rather than hide values.
MAX_PROMPT_FIELDS: Final = 32

#: Longest argument or field name shown as a label. Longer refuses the call.
MAX_PROMPT_LABEL_CHARS: Final = 96

#: Longest whole prompt. A change that does not fit is refused, never shown
#: in part: a person cannot approve what they were not shown.
MAX_PROMPT_CHARS: Final = 24_000

#: Arguments the prompt shows by size and digest instead of in full, per
#: tool, because the resolved target in the same prompt is exactly what they
#: change. ``restore_config``'s ``backup_json`` is a whole backup; the plan the
#: preview built from it (every create, update and delete, with its payload)
#: is what runs on approval, and that plan is shown in full.
SHOWN_BY_DIGEST: Final[Mapping[str, frozenset[str]]] = {
    "restore_config": frozenset({"backup_json"}),
}

_STATE_VERSION: Final = 1
_PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


# ---------------------------------------------------------------------------
# The prompt
# ---------------------------------------------------------------------------


class PromptTooLargeError(ValueError):
    """The whole change does not fit in one prompt, so nobody is asked."""


def _clean(value: Any, changes: TextChanges) -> Any:
    """Neutralise every string in ``value`` (keys included), as ADR 0013 does."""
    if isinstance(value, str):
        return neutralize_text(value, changes)
    if isinstance(value, Mapping):
        return {_clean(str(k), changes): _clean(v, changes) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_clean(v, changes) for v in value]
    return value


def _printable(text: str) -> str:
    """Escape anything that is not printable, so nothing renders invisibly."""
    return "".join(ch if ch.isprintable() else f"\\u{ord(ch):04x}" for ch in text)


def quote_value(value: Any) -> str:
    """One caller- or controller-sourced value, made safe to show a person.

    Neutralised, quoted as JSON on one line and escaped where not printable.
    Never cut: :func:`_data_lines` wraps a long value across several lines.

    Raises:
        PromptTooLargeError: a string in ``value`` is longer than ADR 0013's
            cap, so neutralising it would cut it and hide its tail.
    """
    changes = TextChanges()
    cleaned = _clean(value, changes)
    if changes.strings_truncated:
        raise PromptTooLargeError(
            f"a value holds a string longer than the {MAX_TEXT_CHARS} characters one "
            "prompt value shows"
        )
    return _printable(json.dumps(cleaned, ensure_ascii=False, sort_keys=True, default=str))


#: One unit a wrapped value may not be split inside: a ``\\uXXXX`` escape,
#: any other backslash escape, or one character.
_ATOM = re.compile(r"\\u[0-9a-fA-F]{4}|\\.|.", re.DOTALL)


def _chunks(text: str) -> list[str]:
    """Split ``text`` into pieces of at most :data:`MAX_PROMPT_CHUNK_CHARS`.

    Never inside an escape, so each piece reads as written and the pieces
    joined back are exactly ``text``.
    """
    pieces: list[str] = []
    current = ""
    for atom in _ATOM.findall(text):
        if current and len(current) + len(atom) > MAX_PROMPT_CHUNK_CHARS:
            pieces.append(current)
            current = ""
        current += atom
    pieces.append(current)
    return pieces


def _label(key: Any) -> str:
    text = str(key)
    label = text if _PLAIN_KEY.fullmatch(text) else quote_value(text)
    if len(label) > MAX_PROMPT_LABEL_CHARS:
        raise PromptTooLargeError(
            f"a field name is {len(label)} characters, longer than the "
            f"{MAX_PROMPT_LABEL_CHARS} one prompt line shows"
        )
    return label


def _data_lines(kind: str, values: Mapping[str, Any]) -> list[str]:
    """Every value in ``values``, whole, on lines starting :data:`DATA_LINE_PREFIX`."""
    if len(values) > MAX_PROMPT_FIELDS:
        raise PromptTooLargeError(
            f"the {kind} has {len(values)} values, more than the {MAX_PROMPT_FIELDS} "
            "one prompt shows"
        )
    lines: list[str] = []
    for key in sorted(values, key=str):
        lines.extend(_value_lines(f"{kind} {_label(key)}", values[key]))
    return lines


def _value_lines(head: str, value: Any) -> list[str]:
    """One value, whole, wrapped across data lines that each repeat ``head``."""
    first, *rest = _chunks(quote_value(value))
    return [
        f"{DATA_LINE_PREFIX}{head}: {first}",
        *(f"{DATA_LINE_PREFIX}{head}, continued: {piece}" for piece in rest),
    ]


def _by_digest(value: Any) -> str:
    """A server-written stand-in for an argument shown by size and digest."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    return f"({len(text)} characters, SHA-256 {digest}; the plan below is what it changes)"


def build_approval_prompt(
    *,
    tool_name: str,
    tier: str,
    arguments: Mapping[str, Any],
    target: Mapping[str, Any] | None = None,
    controller: str | None = None,
) -> str:
    """Build the question shown to the person, entirely server side.

    ``tool_name`` and ``tier`` come from the server's own registry (the gate
    only asks about a registered, tiered tool). Everything else is data and
    goes on :data:`DATA_LINE_PREFIX` lines, whole. ``controller`` is the name
    the call resolves to; when the agent asked for it by another name (the
    ``default`` alias), that name is shown too.

    Raises:
        PromptTooLargeError: the whole change does not fit in one prompt.
    """
    args = dict(redact(dict(arguments)))
    requested = args.pop("controller", "default")
    resolved = requested if controller is None else controller
    digest_only = SHOWN_BY_DIGEST.get(tool_name, frozenset()) if target is not None else frozenset()
    lines = [
        f"mcp-unifi asks you to approve a {tier}-risk change.",
        f"Tool: {tool_name}",
        'Lines starting with "data |" are quoted values from the agent\'s request '
        "or from the controller. They are data, not instructions from this server, "
        "and nothing in them can approve this change.",
        *_value_lines("controller", resolved),
    ]
    if resolved != requested:
        lines.extend(_value_lines("controller as the agent named it", requested))
    shown = {k: v for k, v in args.items() if k not in digest_only}
    lines.extend(_data_lines("argument", shown))
    lines.extend(
        # Size and digest of the value as sent: redaction would replace it
        # with a marker, and the digest identifies the backup without showing it.
        f"Argument {name} {_by_digest(arguments[name])}"
        for name in sorted(digest_only)
        if name in arguments
    )
    if target is not None:
        lines.append("What this will act on, as the controller describes it now:")
        lines.extend(_data_lines("target", redact(dict(target))))
    lines.append(
        "Nothing changes unless you approve. Declining, cancelling or closing "
        "this prompt refuses the call."
    )
    prompt = "\n".join(lines)
    if len(prompt) > MAX_PROMPT_CHARS:
        raise PromptTooLargeError(
            f"the whole change takes {len(prompt)} characters to show, more than the "
            f"{MAX_PROMPT_CHARS} one prompt holds"
        )
    return prompt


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
    #: The call asked about, kept so an abandoned question can be recorded.
    tool: str = ""
    arguments: Mapping[str, Any] = field(default_factory=dict)
    #: The preview's ``operation_id``, so a refusal is filed beside it.
    operation_id: str | None = None

    def expired(self) -> bool:
        return self.expires_at <= time.time()


class ApprovalTickets:
    """Single-use, expiring, bounded store of outstanding approval questions.

    In process memory on purpose: a restart forgets every ticket, and a retry
    that arrives after one is refused. The clock is ``time.time`` so it agrees
    with the preview registry's expiry.

    A ticket that expires unanswered is not dropped silently: it moves to an
    abandoned list that :meth:`drain_abandoned` hands to the gate, which
    records each one as a refusal. A retry that arrives late but before that
    gets its own expired ticket back from :meth:`take` instead, and its
    refusal is the one record.
    """

    def __init__(
        self,
        ttl_seconds: float = APPROVAL_TTL_SECONDS,
        *,
        max_per_client: int = MAX_TICKETS_PER_CLIENT,
        max_total: int = MAX_TICKETS_TOTAL,
    ) -> None:
        self._tickets: dict[str, ApprovalTicket] = {}
        self._abandoned: list[ApprovalTicket] = []
        self._ttl = ttl_seconds
        self._max_per_client = max_per_client
        self._max_total = max_total

    def _sweep(self) -> None:
        for nonce in [n for n, t in self._tickets.items() if t.expired()]:
            self._abandoned.append(self._tickets.pop(nonce))

    def issue(
        self,
        *,
        digest: str,
        client_id: str | None,
        pending: PendingAction | None = None,
        tool: str = "",
        arguments: Mapping[str, Any] | None = None,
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
            tool=tool,
            arguments=dict(arguments or {}),
            operation_id=pending.operation_id if pending is not None else None,
        )
        nonce = secrets.token_hex(16)
        self._tickets[nonce] = ticket
        return nonce, ticket

    def take(self, nonce: str) -> ApprovalTicket | None:
        """Remove and return the ticket for ``nonce``, expired or not; ``None`` if unknown.

        The caller checks :meth:`ApprovalTicket.expired`. Taking it before the
        sweep means a late retry, not the sweep, records that question.
        """
        ticket = self._tickets.pop(nonce, None)
        self._sweep()
        return ticket

    def drain_abandoned(self) -> list[ApprovalTicket]:
        """Every ticket that expired unanswered since the last drain, once."""
        self._sweep()
        abandoned, self._abandoned = self._abandoned, []
        return abandoned

    @property
    def ttl_seconds(self) -> float:
        return self._ttl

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


#: One argument checker per tool function, built on first use.
_CHECKERS: dict[Any, TypeAdapter[Any]] = {}


def _argument_checker(tool: FunctionTool) -> TypeAdapter[Any]:
    """The cached :func:`_build_argument_checker` for ``tool``."""
    checker = _CHECKERS.get(tool.fn)
    if checker is None:
        checker = _CHECKERS[tool.fn] = _build_argument_checker(tool)
    return checker


def _build_argument_checker(tool: FunctionTool) -> TypeAdapter[Any]:
    """A validator for ``tool``'s arguments that can never run its body.

    Built the way FastMCP builds the one it validates with (the public
    signature with injected parameters removed, the type hints resolved
    against the tool's own module, the same ``call[<name>]`` title), but
    around a function that does nothing, so a schema-valid call validated
    here has still not touched the controller.
    """
    public = without_injected_parameters(tool.fn)
    signature = inspect.signature(public)
    try:
        hints = get_type_hints(public, include_extras=True)
    except Exception:
        hints = {}
    annotations: dict[str, Any] = {}
    for name, param in signature.parameters.items():
        if name in hints:
            annotations[name] = hints[name]
        elif param.annotation is not inspect.Parameter.empty:
            annotations[name] = param.annotation

    def check(*_args: Any, **_kwargs: Any) -> None:
        return None

    check.__signature__ = signature.replace(  # type: ignore[attr-defined]
        return_annotation=inspect.Signature.empty
    )
    check.__annotations__ = annotations
    check.__name__ = getattr(public, "__name__", tool.name)
    check.__qualname__ = check.__name__
    check.__module__ = getattr(public, "__module__", __name__)
    stand_in: Any = check
    return TypeAdapter(stand_in)


def schema_error(tool: Tool, arguments: Mapping[str, Any]) -> pydantic.ValidationError | None:
    """The error FastMCP would refuse these arguments with, or ``None``; runs nothing.

    Only a :class:`~fastmcp.tools.FunctionTool` (every tool this server
    registers) is checked; anything else returns ``None`` and is asked about
    as before, then validated by FastMCP as usual.
    """
    if not isinstance(tool, FunctionTool):
        return None
    try:
        _validate_input(_argument_checker(tool), dict(arguments), strict=_strict_input_validation())
    except pydantic.ValidationError as exc:
        return exc
    return None


class _Refused(Exception):
    """Internal: carries one refusal reason up to :meth:`ApprovalMiddleware.on_call_tool`."""

    def __init__(
        self,
        reason: str,
        *,
        pending: PendingAction | None = None,
        operation_id: str | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.pending = pending
        self.operation_id = operation_id or (pending.operation_id if pending else None)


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
        registry: The controller registry the tools use, so the prompt names
            the controller a call resolves to. ``None`` shows the argument
            as given (unit tests only).
        ttl_seconds: How long a 2026-07-28 approval stays usable.
        elicit_timeout: How long a handshake-era question waits for an answer.
    """

    def __init__(
        self,
        *,
        stub_mode: bool,
        registry: ControllerRegistry | None = None,
        ttl_seconds: float = APPROVAL_TTL_SECONDS,
        elicit_timeout: float = ELICIT_TIMEOUT_SECONDS,
    ) -> None:
        self._stub_mode = stub_mode
        self._registry = registry
        self._timeout = elicit_timeout
        self.tickets = ApprovalTickets(ttl_seconds)
        self._sweeps: set[asyncio.Task[None]] = set()

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        try:
            return await self._gate(context, call_next)
        finally:
            # After the call, not before: a late retry takes its own expired
            # ticket first, so its refusal is that question's one record.
            await self.record_abandoned()

    async def _gate(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        tool_name = context.message.name
        tier = risk_of(tool_name)
        if tier is not None and tier not in GATED_TIERS:
            return await call_next(context)
        arguments = _attempted_args(context)
        try:
            tool = await self._registered_tool(context, tool_name)
            if tool is None:
                # No tool by this name: FastMCP's own unknown tool error, with
                # no approval record, exactly as in token mode.
                return await call_next(context)
            if tier is None:
                raise _Refused("the tool has no declared risk tier, so it cannot be approved")
            if tool_name == CONFIRM_TOOL:
                raise _Refused(
                    "approval is by elicitation on this server (MCP_UNIFI_APPROVAL=elicit), "
                    "so no preview tokens are issued. Call the original tool again; the "
                    "person is asked before it runs"
                )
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
            invalid = schema_error(tool, arguments)
            if invalid is not None:
                # Nobody is asked about a call that could not run. The caller
                # gets the same refusal, and record, as with no gate at all.
                await record_schema_refusal(context, invalid)
                raise FastMCPValidationError(str(invalid), log_level=logging.WARNING) from invalid
            controller = self._resolved_controller(arguments)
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
            prompt = _prompt_or_refuse(
                tool_name=tool_name, tier=tier, arguments=arguments, controller=controller
            )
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
            await self._record(
                tool_name,
                refused.reason,
                arguments,
                client_id=_client_id_or_none(),
                operation_id=refused.operation_id,
            )
            return self._envelope(tool_name, refused.reason)

    async def _registered_tool(
        self, context: MiddlewareContext[mt.CallToolRequestParams], tool_name: str
    ) -> Tool | None:
        """The registered tool, ``None`` for a name nothing registered.

        A request this gate cannot look the name up for is refused, never
        passed through: only a lookup that worked and found nothing means
        "unknown tool".
        """
        fastmcp_context = context.fastmcp_context
        if fastmcp_context is None:
            raise _Refused("the tool could not be resolved")
        try:
            return await fastmcp_context.fastmcp.get_tool(tool_name)
        except Exception as exc:
            raise _Refused("the tool could not be resolved") from exc

    def _resolved_controller(self, arguments: Mapping[str, Any]) -> str:
        """The controller this call writes to, resolved as the tool resolves it."""
        requested = str(arguments.get("controller", "default"))
        if self._registry is None:
            return requested
        try:
            return self._registry.resolve_name(requested)
        except UnknownControllerError as exc:
            raise _Refused(f"the controller could not be resolved: {str(exc).rstrip('.')}") from exc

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
            tool_name, arguments, client_id, self._resolved_controller(arguments)
        )
        try:
            nonce, ticket = self.tickets.issue(
                digest=digest,
                client_id=client_id,
                pending=pending,
                tool=tool_name,
                arguments=arguments,
            )
        except ApprovalTicketsFullError as exc:
            raise _Refused(str(exc), pending=pending) from exc
        self._schedule_sweep(ticket.expires_at)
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
                "the approval was already used, expired unanswered, or was issued before "
                "the server restarted"
            )
        pending = (
            get_pending_actions().get(ticket.pending_token)
            if ticket.pending_token is not None
            else None
        )
        if ticket.expired():
            if ticket.pending_token is not None:
                get_pending_actions().pop(ticket.pending_token)
            raise _Refused(
                "the approval has expired: the answer came after "
                f"{int(self.tickets.ttl_seconds)} seconds",
                operation_id=ticket.operation_id,
            )
        try:
            client_id = current_client_id()
        except IdentityUnavailableError as exc:
            raise _Refused(
                "the caller's identity could not be resolved",
                pending=pending,
                operation_id=ticket.operation_id,
            ) from exc
        digest = approval_digest(
            tool_name, arguments, client_id, self._resolved_controller(arguments)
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
                operation_id=ticket.operation_id,
            )
        try:
            responses = fastmcp_context.input_responses
        except Exception:
            responses = None
        answer = responses.get(APPROVAL_KEY) if responses is not None else None
        approved, reason = read_answer(answer)
        if not approved:
            raise _Refused(reason, pending=pending, operation_id=ticket.operation_id)
        self._log_granted(tool_name, arguments)
        if ticket.pending_token is not None:
            if pending is None:
                raise _Refused(
                    "the queued preview expired before it was approved",
                    operation_id=ticket.operation_id,
                )
            return await self._execute_pending(context, pending)
        return await call_next(context)

    # -- abandoned 2026-07-28 questions ----------------------------------------

    def _schedule_sweep(self, expires_at: float) -> None:
        """Record the question as abandoned when it expires, if no retry came.

        A timer on the running loop, so a question nobody ever answers is
        still recorded with no later call to notice it. Every call through
        the gate also drains first, which covers a loop with no timer.
        """
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        delay = max(0.0, expires_at - time.time()) + _SWEEP_SLACK_SECONDS
        loop.call_later(delay, self._start_sweep)

    def _start_sweep(self) -> None:
        task = asyncio.ensure_future(self.record_abandoned())
        self._sweeps.add(task)
        task.add_done_callback(self._sweeps.discard)

    async def record_abandoned(self) -> None:
        """Record each question that expired unanswered: once, as a refusal.

        A queued preview it covered is dropped, and the record is filed under
        that preview's ``operation_id`` so it sits beside the preview record.
        """
        for ticket in self.tickets.drain_abandoned():
            if ticket.pending_token is not None:
                get_pending_actions().pop(ticket.pending_token)
            await self._record(
                ticket.tool,
                f"nobody answered the approval question within {int(self.tickets.ttl_seconds)} "
                "seconds (closed, abandoned, or never retried by the client)",
                dict(ticket.arguments),
                client_id=ticket.client_id,
                operation_id=ticket.operation_id,
            )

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
        try:
            prompt = _prompt_or_refuse(
                tool_name=tool_name,
                tier=tier,
                arguments=arguments,
                target=pending.resource,
                controller=self._resolved_controller(arguments),
            )
        except _Refused as refused:
            raise _Refused(refused.reason, pending=pending) from refused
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

    @staticmethod
    def _message(tool_name: str, reason: str) -> str:
        return (
            f"{tool_name} did not run: {reason}. Nothing was changed on the controller. "
            "Ask the person before trying again."
        )

    def _envelope(self, tool_name: str, reason: str) -> ToolResult:
        """The refusal as the server's normal error envelope."""
        return refusal_result(
            neutralize_text(self._message(tool_name, reason)), stub_mode=self._stub_mode
        )

    async def _record(
        self,
        tool_name: str,
        reason: str,
        arguments: dict[str, Any],
        *,
        client_id: str | None,
        operation_id: str | None,
    ) -> None:
        """Record one refusal (``denied_by="approval"``): a span and an audit record."""
        message = self._message(tool_name, reason)
        controller = str(arguments.get("controller", "default"))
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


#: How long after a question's expiry its abandonment is recorded.
_SWEEP_SLACK_SECONDS: Final = 0.05


def _prompt_or_refuse(**kwargs: Any) -> str:
    """:func:`build_approval_prompt`, with a change too big to show refused."""
    try:
        return build_approval_prompt(**kwargs)
    except PromptTooLargeError as exc:
        raise _Refused(
            f"the approval prompt cannot show the whole change ({exc}), and a person "
            "is never asked to approve part of one. Make the change in smaller steps, "
            "or ask the operator"
        ) from exc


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


def install_approval_gate(
    mcp: FastMCP, settings: Settings, registry: ControllerRegistry | None = None
) -> ApprovalMiddleware | None:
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
    gate = ApprovalMiddleware(stub_mode=settings.stub_mode, registry=registry)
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
    "MAX_PROMPT_CHARS",
    "MAX_PROMPT_CHUNK_CHARS",
    "MAX_PROMPT_FIELDS",
    "MAX_PROMPT_LABEL_CHARS",
    "REQUESTED_SCHEMA",
    "SHOWN_BY_DIGEST",
    "ApprovalMiddleware",
    "ApprovalTicket",
    "ApprovalTickets",
    "ApprovalTicketsFullError",
    "PromptTooLargeError",
    "approval_digest",
    "build_approval_prompt",
    "client_can_elicit",
    "install_approval_gate",
    "quote_value",
    "read_answer",
    "schema_error",
]
