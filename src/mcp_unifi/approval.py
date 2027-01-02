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

Other tools that change an existing record by its id get the same help from
the gate itself, which reads the record and shows what it is
(:mod:`mcp_unifi.approval_targets`).

THE PROMPT IS AN INJECTION TARGET
---------------------------------
The prompt is shown to a person and it carries text the agent chose (the
arguments) and text anyone who can name a device chose (the resolved
target). It is built here, never from tool output. A secret the agent chose is
shown, because the person cannot approve a passphrase they cannot see (#328);
a secret the controller holds is masked (:func:`prompt_redact`, which keeps
the shape and the references around it). Every value is quoted as JSON (so it
cannot end its own quotes or start a new line) with every character that is
not printable shown as an escape, and is placed on lines that start with
:data:`DATA_LINE_PREFIX`. Nothing is neutralised or replaced, so two
different values never look alike. Every other line is fixed server text.
Nothing is cut: a long value continues on further data lines, and a prompt
too big to show whole (:data:`MAX_PROMPT_CHARS`,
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
import math
import re
import secrets
import time
import unicodedata
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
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
from mcp import types as mt
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import TypeAdapter

from mcp_unifi import audit, telemetry
from mcp_unifi._fastmcp_compat import strict_input_validation, validate_input
from mcp_unifi.approval_targets import (
    RECORD_TARGETS,
    TargetLookupError,
    TargetUnavailableError,
    bound_to,
    read_target,
)
from mcp_unifi.audit import MAX_RECORD_DEPTH, controller_label, recordable
from mcp_unifi.dispatcher import ControllerRegistry, UnknownControllerError
from mcp_unifi.modules._audit import approved_through, risk_of, tool_mutates
from mcp_unifi.modules.network._pending import (
    PREVIEW_TOOLS,
    IdentityUnavailableError,
    PendingAction,
    capture_pending,
    current_client_id,
    get_pending_actions,
)
from mcp_unifi.redaction import REDACTED_OUTPUT, is_sensitive, redact
from mcp_unifi.scoping import (
    DENIED_BY_AUDIT,
    _attempted_args,
    _lookup_tool,
    record_schema_refusal,
    refusal_result,
)
from mcp_unifi.untrusted import neutralize_text, neutralize_untrusted_text

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from mcp_unifi.config import Settings

logger = logging.getLogger("mcp_unifi.approval")

#: ``denied_by`` value for a call this gate refused (ADR 0006).
DENIED_BY_APPROVAL: Final = "approval"

#: ``approved_by`` value on the audit record of a call that ran because a
#: person said yes to this gate's question.
APPROVED_BY_ELICITATION: Final = "elicitation"

#: Risk tiers that need a person's approval before they run.
GATED_TIERS: Final = frozenset({"high", "critical"})

#: The tool that executes a queued preview. Refused when called directly.
CONFIRM_TOOL: Final = "confirm_destructive_action"

#: Seconds an approval may take, from the question being asked to the answer
#: being used. Matches the preview token lifetime.
APPROVAL_TTL_SECONDS: Final = 300.0

#: Seconds the handshake-era gate waits for the client to answer.
ELICIT_TIMEOUT_SECONDS: Final = 300.0

#: How long a question recorded as abandoned is remembered, so a retry that
#: comes later still is filed under its operation. The SDK's sealed request
#: state lives 600 seconds, so no retry can arrive after this.
RECORDED_RETENTION_SECONDS: Final = 600.0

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


def _escape(ch: str) -> str:
    """One character as a JSON escape: ``\\uXXXX``, or a surrogate pair past U+FFFF."""
    code = ord(ch)
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    code -= 0x10000
    return f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}"


#: Characters ``str.isprintable`` passes that still render as nothing: the
#: Hangul fillers, the braille blank, the combining grapheme joiner, the two
#: Khmer inherent vowels and the Mongolian free variation selectors. Format
#: characters (category Cf) and the variation selectors are caught by
#: category and range in :func:`_visible`.
_BLANK_LOOKING: Final = frozenset(
    "\u115f\u1160\u3164\uffa0\u2800\u034f\u17b4\u17b5\u180b\u180c\u180d\u180f"
)


def _visible(ch: str) -> bool:
    """Whether ``ch`` renders as itself, so it can be shown unescaped."""
    if not ch.isprintable() or ch in _BLANK_LOOKING:
        return False
    code = ord(ch)
    if 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF:
        return False
    return unicodedata.category(ch) != "Cf"


def _printable(text: str) -> str:
    """Escape anything that would not render as itself, so nothing hides.

    The escapes are JSON's own, so the shown text still parses back to the
    exact value: a tab, a zero-width space, a Hangul filler and U+FFFD each
    look different.
    """
    return "".join(ch if _visible(ch) else _escape(ch) for ch in text)


def quote_value(value: Any) -> str:
    """One caller- or controller-sourced value, shown losslessly and safely.

    Quoted as JSON on one line (so it cannot end its own quotes or start a
    line) with every character that is not printable escaped visibly. Nothing
    is replaced or cut, so two different values never look alike, and
    ``json.loads`` of the shown text gives the value back exactly. A long
    value wraps across several lines (:func:`_data_lines`).
    """
    return _printable(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str))


#: The only places a value under a sensitive key is shown unmasked: for a
#: sensitive key whose value is a list of entries, the entry fields named here
#: hold references, not secrets, and the person needs them to judge the change.
#: ``private_preshared_keys``: each entry's ``networkconf_id`` is the network a
#: client using that key lands on. Add a path only with that kind of reason.
REFERENCES_UNDER_SECRET: Final[Mapping[str, frozenset[str]]] = {
    "private_preshared_keys": frozenset({"networkconf_id"}),
}

#: Every field a ``private_preshared_keys`` entry may hold. An entry with any
#: other key is masked whole: an unknown key may itself be the secret.
_KNOWN_ENTRY_FIELDS: Final[Mapping[str, frozenset[str]]] = {
    "private_preshared_keys": frozenset({"password", "networkconf_id"}),
}


def _masked(key: str, value: Any) -> Any:
    """The value of sensitive key ``key``: masked, keeping only known references.

    A list keeps its length (how many keys, not what they are). Every other
    leaf is masked, booleans included, and dict keys are never shown, except
    the entry fields of :data:`REFERENCES_UNDER_SECRET` at their exact path.
    """
    lowered = key.lower()
    shown = REFERENCES_UNDER_SECRET.get(lowered)
    if isinstance(value, list | tuple):
        if shown is not None:
            return [_masked_entry(entry, shown, _KNOWN_ENTRY_FIELDS[lowered]) for entry in value]
        return [REDACTED_OUTPUT for _ in value]
    return REDACTED_OUTPUT


def _masked_entry(entry: Any, shown: frozenset[str], known: frozenset[str]) -> Any:
    if not isinstance(entry, Mapping) or not all(str(k) in known for k in entry):
        return REDACTED_OUTPUT
    return {
        str(k): v if str(k) in shown and isinstance(v, str) else REDACTED_OUTPUT
        for k, v in entry.items()
    }


def prompt_redact(value: Any) -> Any:
    """Mask the secrets in ``value`` and keep everything else a person must see.

    :func:`~mcp_unifi.redaction.redact` replaces the whole value under a
    sensitive key with one marker, which is right for responses and the audit
    log. Here the value under a sensitive key is masked by :func:`_masked`:
    the same, except that a list keeps its length and the known reference
    fields of :data:`REFERENCES_UNDER_SECRET` stay visible, so a private
    pre-shared key change shows how many keys there are and which network
    each grants. Everything outside a sensitive key is shown as sent.
    """
    if isinstance(value, Mapping):
        return {
            str(key): _masked(str(key), item) if is_sensitive(str(key)) else prompt_redact(item)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [prompt_redact(item) for item in value]
    return value


#: One unit a wrapped value may not be split inside: a surrogate pair, a
#: ``\\uXXXX`` escape, any other backslash escape, or one character.
_ATOM = re.compile(r"\\ud[89ab][0-9a-f]{2}\\ud[c-f][0-9a-f]{2}|\\u[0-9a-fA-F]{4}|\\.|.", re.DOTALL)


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


def _holds_secret(value: Any) -> bool:
    """True when a sensitive key anywhere in ``value`` carries something.

    Decided by the key, never by comparing with the masked form: an agent can
    send the mask itself, and ``[REDACTED]`` is a valid WPA passphrase.
    """
    if isinstance(value, Mapping):
        return any(
            item not in (None, "") if is_sensitive(str(key)) else _holds_secret(item)
            for key, item in value.items()
        )
    return isinstance(value, list | tuple) and any(_holds_secret(item) for item in value)


def _created_by_restore(tool_name: str, target: Mapping[str, Any]) -> list[Any]:
    """The payloads a ``restore_config`` plan would create, from the agent's backup."""
    if tool_name != "restore_config":
        return []
    return [e.get("payload") for e in target.get("plan", []) if e.get("action") == "create"]


def _target_for_prompt(tool_name: str, target: Mapping[str, Any]) -> dict[str, Any]:
    """The resolved target with the controller's secrets masked.

    The one part of a target the agent wrote is the ``payload`` of each create
    in a ``restore_config`` plan: it comes from the backup in the call and is
    what gets written, so it is shown as sent. Every other plan entry may hold
    a live record.
    """
    shown: dict[str, Any] = dict(prompt_redact(dict(target)))
    if tool_name == "restore_config":
        shown["plan"] = [
            {**masked, "payload": entry["payload"]}
            if entry.get("action") == "create" and "payload" in entry
            else masked
            for entry, masked in zip(target.get("plan", []), shown.get("plan", []), strict=True)
        ]
    return shown


def _by_digest(value: Any) -> str:
    """A server-written stand-in for an argument shown by size and digest."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    return f"({len(text)} characters, SHA-256 {digest}; the plan below is what it changes)"


def _is_unset(value: Any) -> bool:
    """True for a default that stands for "not supplied" and is never sent as a value.

    Tools with an integer argument that may be left out use ``0`` or ``-1`` for
    it (``width_mhz``, ``pd_size``, ``prefix_id``). Shown as a value, it would
    read as the setting the change makes.
    """
    return value is None or value == "" or (type(value) is int and value <= 0)


#: The arguments that narrow what a new rule matches. Only here does leaving one
#: out widen the change, so only here does the prompt say "any".
MATCH_ARGUMENTS: Mapping[str, frozenset[str]] = {
    "create_firewall_rule": frozenset(
        {
            "src_address",
            "dst_address",
            "src_networkconf_id",
            "dst_networkconf_id",
            "src_firewallgroup_ids",
            "dst_firewallgroup_ids",
            "src_port",
            "dst_port",
        }
    ),
    "create_firewall_policy": frozenset(
        {
            "source_network_ids",
            "destination_network_ids",
            "source_addresses",
            "destination_addresses",
            "destination_ports",
            "connection_states",
        }
    ),
}


def _left_out_lines(tool_name: str, left_out: Mapping[str, Any]) -> list[str]:
    """Server text: names and defaults come from the tool's own signature."""
    unset = {name for name, value in left_out.items() if _is_unset(value)}
    no_limit = unset & MATCH_ARGUMENTS.get(tool_name, frozenset())
    used = [f"{n}={quote_value(v)}" for n, v in sorted(left_out.items()) if n not in unset]
    lines = []
    if used:
        lines.append(f"The agent did not send these, so the tool uses: {', '.join(used)}.")
    if no_limit:
        lines.append(f"The rule has no limit (any) on: {', '.join(sorted(no_limit))}.")
    if unset - no_limit:
        lines.append(
            "Not sent, so the tool picks a default or leaves it out: "
            f"{', '.join(sorted(unset - no_limit))}."
        )
    return lines


def build_approval_prompt(
    *,
    tool_name: str,
    tier: str,
    arguments: Mapping[str, Any],
    target: Mapping[str, Any] | None = None,
    controller: str | None = None,
    left_out: Mapping[str, Any] | None = None,
    target_unknown: bool = False,
) -> str:
    """Build the question shown to the person, entirely server side.

    ``tool_name`` and ``tier`` come from the server's own registry (the gate
    only asks about a registered, tiered tool). Everything else is data and
    goes on :data:`DATA_LINE_PREFIX` lines, whole. ``controller`` is the name
    the call resolves to; when the agent asked for it by another name (the
    ``default`` alias), that name is shown too. ``left_out`` maps each argument
    the agent did not send to the tool's own default (:func:`_left_out`).
    ``target_unknown`` says that the record the call names could not be read.

    Raises:
        PromptTooLargeError: the whole change does not fit in one prompt.
    """
    args = dict(arguments)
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
    if left_out:
        lines.extend(_left_out_lines(tool_name, left_out))
    secret_shown = _holds_secret(shown)
    lines.extend(
        # Size and digest of the value as sent: the digest identifies the
        # backup, and the plan below shows what it changes.
        f"Argument {name} {_by_digest(arguments[name])}"
        for name in sorted(digest_only)
        if name in arguments
    )
    if target is not None:
        lines.append("What this will act on, as the controller describes it now:")
        secret_shown = secret_shown or _holds_secret(_created_by_restore(tool_name, target))
        lines.extend(_data_lines("target", _target_for_prompt(tool_name, target)))
        lines.append(
            "A name or note there is only a label and can be changed without approval. "
            "Check the addresses and ids."
        )
    if target_unknown:
        lines.append(
            "The server could not look up the record this call names: it does not exist, "
            "its name is not unique, or the controller did not answer. Check the id "
            "before you approve."
        )
    if secret_shown:
        lines.append(
            "The agent chose every passphrase, password and key in the arguments, and in "
            "each record a restore creates. Those are shown exactly as they will be "
            "written, never masked. Approve only if each one is what you want."
        )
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
    #: ``time.monotonic()`` and ``time.time()`` values after which no answer
    #: counts. Whichever passes first ends the question: the first clock stands
    #: still while the computer sleeps, and the second can be set back.
    deadline: float
    expires_at: float
    #: The queued preview action this approval would execute, if any.
    pending_token: str | None = None
    #: The call asked about, kept so an abandoned question can be recorded:
    #: a bounded, redacted snapshot (:func:`audit_snapshot`), never the raw
    #: arguments. The digest is what binds the retry.
    tool: str = ""
    arguments: Mapping[str, Any] = field(default_factory=dict)
    #: The preview's ``operation_id``, or a fresh one, so every refusal of
    #: this question (abandoned, late retry) is filed under one operation.
    operation_id: str | None = None
    #: Id of the record the person was shown, if the gate looked one up.
    record_id: str | None = None

    def seconds_left(self) -> float:
        return min(self.deadline - time.monotonic(), self.expires_at - time.time())

    def expired(self) -> bool:
        return self.seconds_left() <= 0


class ApprovalTickets:
    """Single-use, expiring, bounded store of outstanding approval questions.

    In process memory on purpose: a restart forgets every ticket, and a retry
    that arrives after one is refused. Every question ends on two clocks, as
    the preview registry's tokens do (:meth:`ApprovalTicket.expired`).

    A ticket that expires unanswered stays in the store until its abandonment
    record is written: the gate's recorder claims it (:meth:`claim_due`),
    writes the record, and only then removes it (:meth:`finish`). A write that
    fails, times out or is cancelled leaves the ticket for the next run, so no
    question goes unrecorded. Until it is claimed, a late retry still finds
    its expired ticket with :meth:`take`, and that retry's refusal is the one
    record. A retry that arrives while the record is being written, or after,
    finds the question's ``operation_id`` with :meth:`recorded_operation`
    (kept for :data:`RECORDED_RETENTION_SECONDS`, at most
    :data:`MAX_TICKETS_TOTAL` entries, oldest dropped first), so its refusal is
    filed under the same operation.
    """

    def __init__(
        self,
        ttl_seconds: float = APPROVAL_TTL_SECONDS,
        *,
        max_per_client: int = MAX_TICKETS_PER_CLIENT,
        max_total: int = MAX_TICKETS_TOTAL,
    ) -> None:
        self._tickets: dict[str, ApprovalTicket] = {}
        #: Nonces whose abandonment record is being written right now.
        self._recording: set[str] = set()
        #: nonce -> (forget at, operation_id) for questions already recorded.
        self._recorded: dict[str, tuple[float, str | None]] = {}
        self._ttl = ttl_seconds
        self._max_per_client = max_per_client
        self._max_total = max_total

    def _forget_old(self) -> None:
        now = time.monotonic()
        for nonce in [n for n, (at, _) in self._recorded.items() if at <= now]:
            del self._recorded[nonce]

    def issue(
        self,
        *,
        digest: str,
        client_id: str | None,
        pending: PendingAction | None = None,
        tool: str = "",
        arguments: Mapping[str, Any] | None = None,
        record_id: str | None = None,
    ) -> tuple[str, ApprovalTicket]:
        """Store a ticket and return its fresh nonce.

        Tickets awaiting their abandonment record still count against the
        caps: if records cannot be written, new questions are refused rather
        than the store growing without bound.
        """
        self._forget_old()
        held = sum(1 for t in self._tickets.values() if t.client_id == client_id)
        if held >= self._max_per_client or len(self._tickets) >= self._max_total:
            raise ApprovalTicketsFullError(
                f"too many approval questions are waiting for an answer (limit "
                f"{self._max_per_client} per client, {self._max_total} in all). Answer "
                f"or abandon them and try again after {int(self._ttl)} seconds"
            )
        deadline, expires_at = time.monotonic() + self._ttl, time.time() + self._ttl
        if pending is not None:
            deadline = min(deadline, pending.deadline)
            expires_at = min(expires_at, pending.expires_at)
        ticket = ApprovalTicket(
            digest=digest,
            client_id=client_id,
            deadline=deadline,
            expires_at=expires_at,
            pending_token=pending.token if pending is not None else None,
            tool=tool,
            arguments=audit_snapshot(arguments or {}),
            operation_id=pending.operation_id if pending is not None else uuid.uuid4().hex,
            record_id=record_id,
        )
        nonce = secrets.token_hex(16)
        self._tickets[nonce] = ticket
        return nonce, ticket

    def take(self, nonce: str) -> ApprovalTicket | None:
        """Remove and return the ticket for ``nonce``, expired or not.

        ``None`` if unknown, or if its abandonment record is being written
        (:meth:`recorded_operation` then answers for it). The caller checks
        :meth:`ApprovalTicket.expired`.
        """
        if nonce in self._recording:
            return None
        return self._tickets.pop(nonce, None)

    def claim_due(self) -> tuple[str, ApprovalTicket] | None:
        """One expired, unclaimed ticket for the recorder, marked as being written.

        It is ended for good here: if its record cannot be written the ticket
        stays, and a clock that is corrected must not open the question again.
        """
        for nonce, ticket in self._tickets.items():
            if nonce not in self._recording and ticket.expired():
                self._recording.add(nonce)
                self._tickets[nonce] = replace(ticket, deadline=-math.inf)
                return nonce, ticket
        return None

    def finish(self, nonce: str, *, recorded: bool) -> None:
        """End a claim: remove the ticket once recorded, or leave it for a later run.

        A ticket left behind goes to the back, so one record that can never be
        written does not keep :meth:`claim_due` from reaching the others.
        """
        self._recording.discard(nonce)
        ticket = self._tickets.pop(nonce, None)
        if ticket is None:
            return
        if not recorded:
            self._tickets[nonce] = ticket
            return
        self._forget_old()
        forget_at = time.monotonic() + max(self._ttl, RECORDED_RETENTION_SECONDS)
        self._recorded[nonce] = (forget_at, ticket.operation_id)
        while len(self._recorded) > self._max_total:
            del self._recorded[next(iter(self._recorded))]

    def recorded_operation(self, nonce: str) -> tuple[bool, str | None]:
        """``(known, operation_id)`` for a question recorded, or being recorded, as abandoned."""
        self._forget_old()
        if nonce in self._recording:
            ticket = self._tickets.get(nonce)
            return True, ticket.operation_id if ticket is not None else None
        entry = self._recorded.get(nonce)
        return (False, None) if entry is None else (True, entry[1])

    def next_expiry(self) -> float | None:
        """``time.monotonic()`` value at the next unclaimed question's end, or ``None``."""
        left = [t.seconds_left() for n, t in self._tickets.items() if n not in self._recording]
        return time.monotonic() + min(left) if left else None

    @property
    def ttl_seconds(self) -> float:
        return self._ttl

    def __len__(self) -> int:
        return len(self._tickets)


#: Longest audit snapshot an outstanding question keeps, as JSON characters.
MAX_TICKET_SNAPSHOT_CHARS: Final = 8192


def audit_snapshot(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """What a ticket keeps of the arguments: redacted, cleaned and bounded.

    Redacted as the audit log redacts (so ``backup_json`` is never kept) and
    each string cut as ADR 0013 cuts it. If that is still over
    :data:`MAX_TICKET_SNAPSHOT_CHARS`, only the controller and the size are
    kept. The audit record of an abandoned question is written from this.
    """
    snapshot: dict[str, Any] = dict(neutralize_untrusted_text(redact(recordable(arguments))))
    try:
        size = len(json.dumps(snapshot, default=str))
    except (TypeError, ValueError, RecursionError):
        size = MAX_TICKET_SNAPSHOT_CHARS + 1
    if size > MAX_TICKET_SNAPSHOT_CHARS:
        snapshot = {
            "controller": controller_label(arguments),
            "_arguments": f"not kept: over {MAX_TICKET_SNAPSHOT_CHARS} characters",
        }
    return snapshot


def _encode_state(nonce: str, ticket: ApprovalTicket) -> str:
    return json.dumps(
        {"v": _STATE_VERSION, "n": nonce, "d": ticket.digest},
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


def _left_out(tool: Tool, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The defaults that apply to this call because the agent did not send a value.

    A port forward sent without ``src`` is open to every address, and the person
    is told so. ``controller`` has its own prompt line, and a call with
    ``dry_run`` on is never asked about.
    """
    properties = (tool.parameters or {}).get("properties") or {}
    return {
        name: spec.get("default")
        for name, spec in properties.items()
        if name not in arguments and name not in ("controller", "dry_run")
    }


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
        validate_input(_argument_checker(tool), dict(arguments), strict=strict_input_validation())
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
        denied_by: str = DENIED_BY_APPROVAL,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.pending = pending
        self.operation_id = operation_id or (pending.operation_id if pending else None)
        #: The control that refused: this gate, or the audit log (#292).
        self.denied_by = denied_by


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class ApprovalMiddleware(Middleware):
    """Ask a person before any high or critical risk change runs.

    Installed by ``server.build_server`` when ``MCP_UNIFI_APPROVAL=elicit`` (the
    default), inside the scope, policy and read-only gates, so a call any of
    them refuses never reaches a person.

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
        self._recorder: asyncio.Future[None] | None = None
        self._timer: asyncio.TimerHandle | None = None
        self._timer_loop: asyncio.AbstractEventLoop | None = None
        #: When the recorder may run again after a failed run (``time.monotonic``).
        self._retry_after = 0.0

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        # A nudge, never a wait: abandoned questions are recorded by the
        # gate's own recorder task, off every request's path.
        self._schedule_sweep()
        return await self._gate(context, call_next)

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
            record_id, target = None, None
            looked_up = self._registry is not None and tool_name in RECORD_TARGETS
            if self._registry is not None and looked_up:
                # Without an id, a yes to a name alone could land on any record
                # that has the name by then, so there is nothing to ask about.
                by_name = RECORD_TARGETS[tool_name].by_name
                try:
                    found = await read_target(self._registry, tool_name, arguments)
                except TargetUnavailableError as exc:
                    raise _Refused(str(exc)) from exc
                except TargetLookupError as exc:
                    found = None
                    if by_name:
                        raise _Refused(
                            "the controller could not be asked which record this call names. "
                            "Try again when it answers"
                        ) from exc
                if found is not None:
                    record_id, target = found
                elif by_name:
                    raise _Refused(
                        "the server could not look up the record this call names: it does "
                        "not exist, its name is not unique, or it has no id. List the "
                        "records and pass the id"
                    )
            prompt = _prompt_or_refuse(
                tool_name=tool_name,
                tier=tier,
                arguments=arguments,
                target=target,
                controller=controller,
                left_out=_left_out(tool, arguments),
                target_unknown=looked_up and target is None,
            )
            if modern:
                return self._ask_modern(
                    tool_name, arguments, prompt, pending=None, record_id=record_id
                )
            approved, reason = await self._ask_or_record(
                fastmcp_context, prompt, tool_name, arguments, pending=None
            )
            if not approved:
                raise _Refused(reason)
            self._log_granted(tool_name, arguments)
            with approved_through(APPROVED_BY_ELICITATION), bound_to(record_id):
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
                denied_by=refused.denied_by,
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

    async def _ask_or_record(
        self,
        fastmcp_context: Context,
        prompt: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        pending: PendingAction | None,
    ) -> tuple[bool, str]:
        """:meth:`_ask_handshake`, recording a call cancelled while it waits."""
        try:
            return await self._ask_handshake(fastmcp_context, prompt)
        except asyncio.CancelledError:
            if pending is not None:
                get_pending_actions().pop(pending.token)
            # The record is queued before the first suspension, so the
            # cancellation that is still in force cannot lose it.
            await self._record(
                tool_name,
                "the call was cancelled while the approval prompt was open",
                dict(arguments),
                client_id=_client_id_or_none(),
                operation_id=pending.operation_id if pending is not None else None,
            )
            raise

    async def _ask_handshake(self, fastmcp_context: Context, prompt: str) -> tuple[bool, str]:
        """Push ``elicitation/create`` and wait, bounded, for the answer."""
        too_late = (
            False,
            f"no answer to the approval prompt within {int(self._timeout)} seconds",
        )
        expires_at = time.time() + self._timeout
        try:
            with anyio.fail_after(self._timeout):
                answer = await fastmcp_context.session.elicit(
                    message=prompt,
                    requested_schema=REQUESTED_SCHEMA,
                    related_request_id=fastmcp_context.request_id,
                )
        except TimeoutError:
            return too_late
        except Exception as exc:
            logger.warning(
                "approval prompt failed in the client",
                extra={"error_type": type(exc).__name__},
            )
            return False, "the client could not show the approval prompt"
        # The wait above stands still while the computer sleeps.
        return too_late if expires_at <= time.time() else read_answer(answer)

    def _ask_modern(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        prompt: str,
        *,
        pending: PendingAction | None,
        record_id: str | None = None,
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
                record_id=record_id,
            )
        except ApprovalTicketsFullError as exc:
            raise _Refused(str(exc), pending=pending) from exc
        self._schedule_sweep()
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
            recorded, operation_id = self.tickets.recorded_operation(nonce)
            if recorded:
                raise _Refused(
                    "the approval expired unanswered and was already recorded as abandoned",
                    operation_id=operation_id,
                )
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
        with approved_through(APPROVED_BY_ELICITATION), bound_to(ticket.record_id):
            return await call_next(context)

    # -- abandoned 2026-07-28 questions ----------------------------------------

    def _schedule_sweep(self) -> None:
        """Keep one timer armed for when the recorder next has work. Never awaits.

        Called when a question is asked and at the start of every call
        through the gate, as a nudge. There is at most one timer: it is
        re-armed only for an earlier time, a timer left on another (or a
        closed) event loop is replaced, and after a failed run the next one
        waits :data:`RECORD_RETRY_SECONDS`, so a broken audit sink is not
        retried on every call.
        """
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        timer = self._timer
        if timer is not None and (timer.cancelled() or self._timer_loop is not loop):
            timer.cancel()
            timer = self._timer = None
        due = self.tickets.next_expiry()
        if due is None:
            if timer is not None:
                timer.cancel()
                self._timer = None
            return
        wait = max(0.0, max(due, self._retry_after) - time.monotonic())
        if timer is not None and timer.when() <= loop.time() + wait + 1.0:
            return
        if timer is not None:
            timer.cancel()
        self._timer = loop.call_later(wait + _SWEEP_SLACK_SECONDS, self._start_sweep)
        self._timer_loop = loop

    def _start_sweep(self) -> None:
        """Timer callback: start the recorder task unless it is already running."""
        self._timer = None
        recorder = self._recorder
        if recorder is not None and not recorder.done():
            return
        if time.monotonic() < self._retry_after:
            # Armed before the last run failed or was cancelled: wait out the backoff.
            self._schedule_sweep()
            return
        self._recorder = asyncio.ensure_future(self._run_recorder())
        self._recorder.add_done_callback(self._rearm_if_cancelled)

    def _rearm_if_cancelled(self, recorder: asyncio.Future[None]) -> None:
        """Arm the next run after a cancelled one, which could not do it itself.

        A callback, not an ``except`` in the task: a task cancelled before its
        first step never runs its body. It waits out the backoff like any
        failed run, so a loop that is shutting down is not given new work.
        """
        if recorder.cancelled():
            self._retry_after = time.monotonic() + RECORD_RETRY_SECONDS
            self._schedule_sweep()

    async def _run_recorder(self) -> None:
        """The recorder task: record what is due, then re-arm the timer."""
        try:
            recorded = await self.record_abandoned()
        except Exception:
            logger.exception("the recorder of abandoned approval questions failed")
            recorded = False
        if not recorded:
            self._retry_after = time.monotonic() + RECORD_RETRY_SECONDS
        self._schedule_sweep()

    async def record_abandoned(self) -> bool:
        """Record each question that expired unanswered, once, as a refusal.

        Runs on the recorder task, never inside a tool call. Each ticket is
        claimed, its queued preview dropped and its record handed to the audit
        log. The ticket stays claimed until the audit log reports what became
        of that record (``on_written``), which can be after this run has
        stopped waiting: the audit log writes a queued record in its place even
        if nobody waits (issue #292). Written, the ticket is removed. Failed
        or dropped, it goes to the back of the store for a later run, and this
        run stops: a broken sink is tried once per run, not once per ticket,
        and the next run starts with the others. So a record is never
        written twice and never lost to a write that failed late. A wait past
        the audit log's bound, or a cancelled recorder, leaves the ticket
        claimed for the write to settle. Returns whether every due question
        was recorded.
        """
        while (claimed := self.tickets.claim_due()) is not None:
            nonce, ticket = claimed
            settled = False

            def settle(outcome: BaseException | None, nonce: str = nonce) -> None:
                # Called by the audit log once this record's fate is known,
                # which can be long after the wait below gave up.
                nonlocal settled
                settled = True
                self.tickets.finish(nonce, recorded=outcome is None)
                if outcome is not None:
                    # Released after this run stopped: arm a retry, after the backoff.
                    self._retry_after = time.monotonic() + RECORD_RETRY_SECONDS
                    self._schedule_sweep()

            try:
                if ticket.pending_token is not None:
                    get_pending_actions().pop(ticket.pending_token)
                await self._record(
                    ticket.tool,
                    "nobody answered the approval question within "
                    f"{int(self.tickets.ttl_seconds)} seconds (closed, abandoned, or never "
                    "retried by the client)",
                    dict(ticket.arguments),
                    client_id=ticket.client_id,
                    operation_id=ticket.operation_id,
                    strict=True,
                    on_written=settle,
                )
            except audit.AuditWriteTimeoutError:
                # Queued behind a stalled write. The ticket stays claimed until
                # the write settles it; stop this run and back off.
                return False
            except Exception:
                if not settled:
                    # Failed before the record was queued.
                    self.tickets.finish(nonce, recorded=False)
                logger.error(
                    "an abandoned approval question could not be recorded; it stays "
                    "queued and the recorder tries again",
                    extra={"tool": ticket.tool, "operation_id": ticket.operation_id},
                )
                return False
        return True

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
        approved, reason = await self._ask_or_record(
            fastmcp_context, prompt, tool_name, arguments, pending=pending
        )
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
        Only called after an explicit yes, so the record is marked approved.
        """
        confirm = await _lookup_tool(context, CONFIRM_TOOL)
        if confirm is None:
            raise _Refused("the confirm step is not available on this server", pending=pending)
        _refuse_if_audit_unavailable(pending)
        with approved_through(APPROVED_BY_ELICITATION):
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
        strict: bool = False,
        on_written: audit.OnWritten | None = None,
        denied_by: str = DENIED_BY_APPROVAL,
    ) -> None:
        """Record one refusal (``denied_by="approval"``): a span and an audit record.

        ``denied_by`` is ``"audit"`` for an approved change the audit log could
        no longer record when it was about to run (#292).

        ``strict`` re-raises a failed write, for the recorder, which must know
        whether the record landed. A tool call's refusal never raises.
        """
        message = self._message(tool_name, reason)
        controller = controller_label(arguments)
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
                denied_by=denied_by,
            ) as span:
                span.set(telemetry.ATTR_OUTCOME, telemetry.OUTCOME_REFUSED)
            await audit.get_audit_log().emit(
                controller=controller,
                tool=tool_name,
                args=recordable(arguments),
                result=None,
                success=False,
                latency_ms=0.0,
                error=(
                    f"{message} Refused by the approval gate (MCP_UNIFI_APPROVAL=elicit)."
                    if denied_by == DENIED_BY_APPROVAL
                    else message
                ),
                client_id=client_id,
                denied_by=denied_by,
                operation_id=operation_id,
                raise_errors=strict,
                on_written=on_written,
            )
        except Exception:
            if strict:
                raise
            logger.exception(
                "failed to record a refused tool call in the audit log",
                extra={"tool": tool_name, "denied_by": denied_by},
            )


#: How long after a question's expiry its abandonment is recorded.
_SWEEP_SLACK_SECONDS: Final = 0.05

#: How long the recorder waits after a failed run before trying again.
RECORD_RETRY_SECONDS: Final = 30.0


def _refuse_if_audit_unavailable(pending: PendingAction) -> None:
    """Refuse an approved queued change the audit log cannot record now (#292).

    A queued preview runs through the confirm tool's body directly, not as a
    tools/call, so the audit gate (which sits inside this one, beside the
    tool) never sees it. The same check is made here, after the yes.
    """
    if audit.is_unavailable():
        raise _Refused(
            "the audit log cannot record the change now (a write to the audit sink has "
            "stalled, or too many records are waiting); nothing was changed, ask again "
            "once it recovers",
            pending=pending,
            denied_by=DENIED_BY_AUDIT,
        )


def _prompt_or_refuse(**kwargs: Any) -> str:
    """:func:`build_approval_prompt`, with a change too big to show refused."""
    try:
        return build_approval_prompt(**kwargs)
    except PromptTooLargeError as exc:
        way_out = "Make the change in smaller steps, or ask the operator"
        if kwargs["tool_name"] == "restore_config":
            # A restore has no smaller step of its own, and trimming the backup
            # by hand can turn records into deletes, so neither is suggested.
            way_out = (
                "Do not edit the backup to make it fit. Use dry_run=True to read the "
                "plan, then make some of its changes with their own tools, which leaves "
                "a shorter plan, or ask the operator to run this restore with "
                "MCP_UNIFI_APPROVAL=token"
            )
        raise _Refused(
            f"the approval prompt cannot show the whole change ({exc}), and a person "
            f"is never asked to approve part of one. {way_out}"
        ) from exc
    except (ValueError, TypeError, RecursionError) as exc:
        # An integer past Python's digit limit, nesting deep enough to exhaust
        # the stack, or keys JSON cannot order: nothing a person could read.
        raise _Refused(
            "the approval prompt cannot show this change (a value is too deeply nested, "
            "too long a number, or not plain JSON), and a person is never asked to "
            "approve what they cannot read"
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
    scope, policy (ADR 0015) and read-only refusals happen first and never
    prompt a person.
    """
    if settings.approval == "token":
        # The default since 0.34.0, so INFO, not WARNING: packagers (Helm,
        # Smithery, the Desktop bundle) pass "token" explicitly, and a stock
        # install must not warn on every start (Codex review of #298).
        logger.info(
            "approval prompts are off (MCP_UNIFI_APPROVAL=token, the default): "
            "high and critical risk changes run without asking a person, and "
            "deletes, restore_config, set_guest_portal and set_mdns_services use "
            "the preview and confirm_destructive_action handshake, which the "
            "same agent can complete on its own: ceremony, not consent (ADR "
            "0004). Set MCP_UNIFI_APPROVAL=elicit to ask a person first."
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
    "APPROVED_BY_ELICITATION",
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
    "MAX_RECORD_DEPTH",
    "MAX_TICKET_SNAPSHOT_CHARS",
    "RECORDED_RETENTION_SECONDS",
    "RECORD_RETRY_SECONDS",
    "REFERENCES_UNDER_SECRET",
    "REQUESTED_SCHEMA",
    "SHOWN_BY_DIGEST",
    "ApprovalMiddleware",
    "ApprovalTicket",
    "ApprovalTickets",
    "ApprovalTicketsFullError",
    "PromptTooLargeError",
    "approval_digest",
    "audit_snapshot",
    "build_approval_prompt",
    "client_can_elicit",
    "install_approval_gate",
    "prompt_redact",
    "quote_value",
    "read_answer",
    "recordable",
    "schema_error",
]
