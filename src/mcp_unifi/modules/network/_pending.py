"""In-process registry for preview-then-confirm (PtC) destructive actions.

v0.7.0 changed the contract for the six ``delete_*`` tools in the Network
module. Calling ``delete_firewall_rule(rule_id="abc")`` no longer mutates the
controller. Instead the tool:

1. Resolves the target resource via the existing backend lookup.
2. Generates a UUID4 token and stores a :class:`PendingAction` in the
   in-process registry with an expiration (now + ``TOKEN_TTL_SECONDS``).
3. Returns a preview envelope:

   .. code-block:: json

      {
        "preview": true,
        "action": "delete_firewall_rule",
        "controller": "default",
        "resource": {"_id": "abc", "name": "..."},
        "token": "<uuid4>",
        "expires_at": "<iso8601>",
        "confirm_with": "confirm_destructive_action"
      }

Callers commit the change by passing the token back to
:func:`confirm_destructive_action`. The registry resolves the token, runs the
queued executor, removes the token, and returns the original delete-tool
result.

Design notes
------------
* The registry is module-global on purpose: the FastMCP server is one process
  with one event loop and one set of registered tools, so a single shared
  store is enough. ``reset_pending_actions()`` exists for test isolation.
* Lazy cleanup: every ``put``, ``pop``, and ``get`` sweeps expired tokens
  first. No background task, no thread, no signal handler.
* Bounded: ``put`` refuses a new preview once the issuing client holds
  :data:`MAX_PENDING_PER_CLIENT` of them, or the registry holds
  :data:`MAX_PENDING_TOTAL`. It never evicts, so one client at its cap
  cannot cost another client a pending action.
* The executor is captured as an ``async`` callable rather than serialised
  args. The delete tool body builds a tiny closure that does the actual
  backend call, then hands it to the registry. This keeps the registry
  ignorant of resource shape — it only knows "run this when the user
  confirms."
* A token is valid only while two clocks agree that it is. ``time.monotonic``
  stands still while the computer sleeps, and ``time.time`` can be set back;
  either one alone would let a token outlive its five minutes.
* A token belongs to the client that asked for the preview. ``put`` records
  the authenticated ``client_id`` (``None`` on stdio or with auth off) and
  :meth:`PendingActionsRegistry.claim` only hands the action to that same
  client. Another client presenting the token gets the same answer as an
  unknown token, and the token is left in place, so a wrong-client attempt
  can neither execute the owner's change nor cancel it.
* Each pending action remembers the ``event_id`` of the audited preview call
  that queued it, as ``operation_id``. ``confirm_destructive_action`` files
  its own audit record under that id, so the preview and the executed change
  share one ``operation_id`` in the log. The id lives here, server side, and
  never in the token: the token stays an opaque UUID4.
* Identity for this check comes from :func:`current_client_id`, not the
  audit helper. The audit helper turns a failed lookup into ``None`` so
  logging never breaks; here that would make two failed lookups look like
  the same anonymous caller. A failed lookup at preview time marks the token
  unconfirmable, and a failed lookup at confirm time refuses.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from mcp_unifi.modules._audit import current_operation_id
from mcp_unifi.modules.network._common import dump_json
from mcp_unifi.redaction import redact
from mcp_unifi.untrusted import neutralize_untrusted_text

#: How long a preview token stays valid before it's swept. Tracks the spec.
TOKEN_TTL_SECONDS: float = 300.0  # 5 minutes

#: Most previews one issuing client may hold unconfirmed at once. Each entry
#: keeps a resource snapshot alive for the TTL, and a ``restore_config``
#: preview keeps a whole restore plan, so without a cap one caller looping
#: on previews grows the process without bound. Counted per issuer, so one
#: client at its cap is refused while every other client carries on.
MAX_PENDING_PER_CLIENT: int = 50

#: Backstop across every issuer. Only reachable when many distinct clients
#: are each near their own cap at once; one client alone never gets here.
MAX_PENDING_TOTAL: int = 500

#: Every tool whose body only previews: it resolves the target, queues the
#: change here with :meth:`PendingActionsRegistry.put`, and changes nothing.
#: The approval gate (:mod:`mcp_unifi.approval`, ADR 0014) runs these bodies
#: *before* asking the person, so the prompt can show the resolved target, and
#: then executes the queued action on approval. Listing a tool here that
#: changes anything in its body would run that change unapproved, so the set
#: is explicit and ``tests/test_approval.py`` checks it against every ``put``
#: call in the source. A preview tool missing from it fails closed: it is
#: asked about up front and its token can never be confirmed in elicit mode.
PREVIEW_TOOLS: frozenset[str] = frozenset(
    {
        "delete_content_filter",
        "delete_dynamic_dns",
        "delete_firewall_group",
        "delete_firewall_policy",
        "delete_firewall_rule",
        "delete_honeypot",
        "delete_port_forward",
        "delete_port_profile",
        "delete_route",
        "delete_static_dhcp_lease",
        "delete_vlan",
        "delete_wlan",
        "restore_config",
        "set_guest_portal",
        "set_mdns_services",
        "start_firmware_update",
    }
)


class IdentityUnavailableError(RuntimeError):
    """The caller's identity could not be determined, as opposed to absent."""


class PendingActionsFullError(RuntimeError):
    """A new preview was refused because a pending-action cap is reached.

    Raised rather than evicting an older entry: an evicted token would fail
    at confirm time as "unknown or expired" with nothing pointing at why,
    while a refusal here tells the caller at preview time what to do.
    """


def current_client_id() -> str | None:
    """Authenticated ``client_id`` for this request, or ``None`` when there is none.

    ``None`` means no authenticated caller: stdio, or HTTP with auth off,
    where FastMCP's lookup returns ``None``. A lookup that raises is a
    different thing and is raised as :class:`IdentityUnavailableError`, so an
    authorization check can refuse instead of treating it as anonymous.
    """
    try:
        from fastmcp.server.dependencies import get_access_token

        token = get_access_token()
    except Exception as exc:
        raise IdentityUnavailableError("could not resolve the caller's identity") from exc
    return token.client_id if token is not None else None


@dataclass
class PendingAction:
    """One queued destructive action awaiting confirmation.

    Attributes:
        token: UUID4 string returned to the caller.
        action: Name of the destructive tool (e.g. ``"delete_vlan"``).
        controller: Name of the UniFi controller the action targets.
        resource: Snapshot of the resource at preview time. Always carries
            ``_id`` plus whatever subset of fields the tool considered
            user-facing (name, ssid, mac, etc.).
        expires_at: ``time.time()`` value at which the token stops being
            valid, shown to the caller as the expiry.
        executor: Async callable that performs the actual mutation and
            returns the same JSON string the legacy delete tool returned.
        issuer: Authenticated ``client_id`` that requested the preview, or
            ``None`` when there is no authenticated client (stdio, auth off).
        issuer_known: False when the identity lookup failed at preview time.
            Such a token can never be confirmed; the caller previews again.
        operation_id: ``event_id`` of the audited preview call that queued
            this action, or ``None`` when it was queued outside an audited
            call (tests, direct registry use). The confirm record carries it.
        deadline: ``time.monotonic()`` value at which the token stops being
            valid, if ``expires_at`` has not passed first (:meth:`expired`).
            Lazy sweeps drop expired tokens.
    """

    token: str
    action: str
    controller: str
    resource: dict[str, Any]
    expires_at: float
    executor: Callable[[], Awaitable[str]] = field(repr=False)
    issuer: str | None = None
    issuer_known: bool = True
    operation_id: str | None = None
    deadline: float = field(kw_only=True)

    def expired(self) -> bool:
        """True once either clock is past the end: see the module docstring."""
        return self.deadline <= time.monotonic() or self.expires_at <= time.time()

    def expires_at_iso(self) -> str:
        """Return ``expires_at`` formatted as ISO 8601 UTC."""
        return datetime.fromtimestamp(self.expires_at, tz=UTC).isoformat()


#: While set, :meth:`PendingActionsRegistry.put` appends each action it queues
#: to this list as well. See :func:`capture_pending`.
_CAPTURE: ContextVar[list[PendingAction] | None] = ContextVar(
    "mcp_unifi_pending_capture", default=None
)


@contextmanager
def capture_pending() -> Iterator[list[PendingAction]]:
    """Collect every pending action queued inside the ``with`` block.

    The approval gate wraps a preview tool's body in this, so it learns which
    action the body queued without parsing the preview envelope. The list is
    a shared object rather than a value read back from the context variable,
    so it is filled even when the body runs in a copied context.
    """
    captured: list[PendingAction] = []
    reset = _CAPTURE.set(captured)
    try:
        yield captured
    finally:
        _CAPTURE.reset(reset)


class PendingActionsRegistry:
    """Simple in-process dict of ``token -> PendingAction``.

    Concurrency: FastMCP serialises tool calls on a single event loop, so we
    don't need a lock here. The registry is asyncio-friendly by virtue of
    being purely synchronous.
    """

    def __init__(
        self,
        ttl_seconds: float = TOKEN_TTL_SECONDS,
        *,
        max_per_client: int = MAX_PENDING_PER_CLIENT,
        max_total: int = MAX_PENDING_TOTAL,
    ) -> None:
        self._actions: dict[str, PendingAction] = {}
        self._ttl_seconds = ttl_seconds
        self._max_per_client = max_per_client
        self._max_total = max_total

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    def _sweep(self) -> None:
        """Drop expired tokens. Called from every public access path."""
        expired = [tok for tok, act in self._actions.items() if act.expired()]
        for tok in expired:
            self._actions.pop(tok, None)

    def put(
        self,
        action: str,
        controller: str,
        resource: dict[str, Any],
        executor: Callable[[], Awaitable[str]],
    ) -> PendingAction:
        """Register a new pending action and return it.

        Args:
            action: Destructive tool name (used by audit + the preview shape).
            controller: Controller name the action will run against.
            resource: Snapshot of the target resource. Must include ``_id``.
            executor: Zero-arg async callable that performs the mutation and
                returns the tool's normal JSON string response.

        Returns:
            The newly-created :class:`PendingAction`, with its generated
            token and ISO expiration available on the instance.

        Raises:
            PendingActionsFullError: The issuing client already holds
                ``max_per_client`` unconfirmed previews, or the registry holds
                ``max_total``. Nothing is evicted, so no other client's
                pending action is touched.
        """
        self._sweep()
        try:
            issuer, issuer_known = current_client_id(), True
        except IdentityUnavailableError:
            issuer, issuer_known = None, False
        held = sum(
            1
            for act in self._actions.values()
            if act.issuer == issuer and act.issuer_known == issuer_known
        )
        if held >= self._max_per_client:
            raise PendingActionsFullError(
                f"this client already has {held} destructive previews waiting for "
                f"confirmation (limit {self._max_per_client}). Confirm the ones you "
                f"want with confirm_destructive_action, or wait for them to expire "
                f"({int(self._ttl_seconds)} seconds after issue), then preview again."
            )
        if len(self._actions) >= self._max_total:
            raise PendingActionsFullError(
                f"the server is holding {len(self._actions)} destructive previews "
                f"(limit {self._max_total}). Confirm pending previews or wait for "
                f"them to expire ({int(self._ttl_seconds)} seconds after issue), "
                f"then preview again."
            )
        token = str(uuid.uuid4())
        pending = PendingAction(
            token=token,
            action=action,
            controller=controller,
            resource=resource,
            expires_at=time.time() + self._ttl_seconds,
            executor=executor,
            issuer=issuer,
            issuer_known=issuer_known,
            operation_id=current_operation_id(),
            deadline=time.monotonic() + self._ttl_seconds,
        )
        self._actions[token] = pending
        sink = _CAPTURE.get()
        if sink is not None:
            sink.append(pending)
        return pending

    def claim(self, token: str) -> PendingAction | None:
        """Resolve and remove a token, but only for the client that issued it.

        Returns ``None`` for an unknown or expired token, a token issued to a
        different client, a token whose issuer could not be resolved, or when
        the caller's own identity cannot be resolved. A refused token is
        left in place, so a refused attempt can neither run the owner's
        change nor cancel it.
        """
        self._sweep()
        pending = self._actions.get(token)
        if pending is None or not pending.issuer_known:
            return None
        try:
            caller = current_client_id()
        except IdentityUnavailableError:
            return None
        if caller != pending.issuer:
            return None
        return self._actions.pop(token)

    def pop(self, token: str) -> PendingAction | None:
        """Resolve and remove a token regardless of issuer.

        Returns ``None`` if unknown/expired. Tool code must use
        :meth:`claim`; this exists for tests and internal cleanup.
        """
        self._sweep()
        return self._actions.pop(token, None)

    def get(self, token: str) -> PendingAction | None:
        """Resolve a token without removing it. Used by tests / introspection."""
        self._sweep()
        return self._actions.get(token)

    def __len__(self) -> int:
        self._sweep()
        return len(self._actions)

    def __contains__(self, token: object) -> bool:
        if not isinstance(token, str):
            return False
        self._sweep()
        return token in self._actions


#: Module-global registry. One per process; tests reset via
#: :func:`reset_pending_actions`.
_REGISTRY: PendingActionsRegistry = PendingActionsRegistry()


def get_pending_actions() -> PendingActionsRegistry:
    """Return the process-global :class:`PendingActionsRegistry`."""
    return _REGISTRY


def reset_pending_actions(
    ttl_seconds: float = TOKEN_TTL_SECONDS,
    *,
    max_per_client: int = MAX_PENDING_PER_CLIENT,
    max_total: int = MAX_PENDING_TOTAL,
) -> PendingActionsRegistry:
    """Replace the global registry. Test-only entry point.

    Args:
        ttl_seconds: TTL for the fresh registry. Defaults to the production
            5-minute value but tests can shrink it to assert expiration paths
            without ``time.sleep``.
        max_per_client: Per-issuer cap. Tests shrink it to reach it cheaply.
        max_total: Registry-wide cap.
    """
    global _REGISTRY
    _REGISTRY = PendingActionsRegistry(
        ttl_seconds=ttl_seconds, max_per_client=max_per_client, max_total=max_total
    )
    return _REGISTRY


def preview_id(token: str) -> str:
    """Non-secret correlation id for a preview token: its first 8 characters.

    The audit scrubber redacts every key containing ``token``, so the preview
    event's ``result.token`` and the confirm event's ``args.token`` are both
    written as ``***`` and nothing in the log links the two halves. Eight hex
    characters of a UUID4 identify the pair without being enough to confirm.
    """
    return token[:8]


def build_preview_envelope(pending: PendingAction) -> dict[str, Any]:
    """Build the JSON-serialisable preview envelope returned by delete tools.

    Centralised so every delete tool returns the same shape and the
    confirm tool can document the contract in one place.

    Under the approval gate (inside :func:`capture_pending`, ADR 0014) the
    envelope never reaches the caller: the gate asks the person and runs or
    drops the action itself. It still lands in the preview's audit record, so
    there it says how this action is approved instead of naming a confirm
    step nobody can take.
    """
    envelope: dict[str, Any] = {
        "preview_id": preview_id(pending.token),
        "preview": True,
        "action": pending.action,
        "controller": pending.controller,
        "resource": pending.resource,
        "token": pending.token,
        "expires_at": pending.expires_at_iso(),
    }
    if _CAPTURE.get() is None:
        envelope["confirm_with"] = "confirm_destructive_action"
    else:
        envelope["approval"] = "elicitation"
    return envelope


def format_preview_envelope(pending: PendingAction) -> str:
    """Serialise the preview envelope, redacted, with the ``token`` intact.

    ``format_json`` redacts every key containing ``token``, which is right
    for every tool response except this one: the preview token is the value
    the caller must pass back to ``confirm_destructive_action``, and a
    ``[REDACTED]`` token would make every delete unconfirmable. So the
    envelope is redacted first (the ``resource`` snapshot can carry a WLAN
    or network record) and the top-level token is restored afterwards. This
    is one of two places a tool response is serialised without going through
    ``format_json`` (``backup_config`` is the other).

    The envelope is also neutralised like every ``format_json`` response (the
    ``resource`` snapshot holds controller names; ADR 0013), and the token is
    restored after that too. The token is the server's own UUID4 and the
    caller must hand it back byte for byte, so it never passes through the
    sanitiser at all, rather than relying on a UUID holding nothing the
    sanitiser would change. What ``confirm_destructive_action`` executes is
    the action stored server side under that token, never the displayed
    ``resource``, so neutralising the display cannot change what is deleted.
    """
    envelope = build_preview_envelope(pending)
    out = neutralize_untrusted_text(redact(envelope))
    out["token"] = envelope["token"]
    return dump_json(out)


__all__ = [
    "MAX_PENDING_PER_CLIENT",
    "MAX_PENDING_TOTAL",
    "PREVIEW_TOOLS",
    "TOKEN_TTL_SECONDS",
    "PendingAction",
    "PendingActionsFullError",
    "PendingActionsRegistry",
    "build_preview_envelope",
    "capture_pending",
    "format_preview_envelope",
    "get_pending_actions",
    "preview_id",
    "reset_pending_actions",
]
