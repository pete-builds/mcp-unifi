"""Audit decorator and write-classification for MCP tool functions.

Step 4 wires every tool through a small ``@audited("<tool_name>", mutates=..., risk=...)``
wrapper so every invocation emits one :class:`mcp_unifi.audit.AuditEvent` to the
configured sink. The decorator deliberately lives at the **tool layer** (not the
backend method layer) so the captured envelope reflects user-facing tool intent:
the original kwargs, the original tool name, the controller the caller asked for.

Read/write classification (v0.21)
---------------------------------
``mutates`` is a **required** keyword argument. It declares whether the tool
changes state anywhere outside this process — controller configuration, device
state, or controller-side work. :class:`mcp_unifi.scoping.WriteGateMiddleware`
uses it to enforce ``MCP_UNIFI_READONLY``.

Why here, and why required:

* It is declared at the registration site, next to the tool body and its
  ``Side effects:`` docstring, so a reviewer classifies and implements in the
  same diff.
* Being required makes the gate fail closed at *import* time. Adding a tool
  without classifying it raises ``TypeError`` and the server refuses to boot —
  there is no default that silently leaves a new mutating tool callable while
  ``MCP_UNIFI_READONLY=true``.
* It reuses the decorator every tool already carries rather than adding a
  parallel mechanism.

Classification is recorded in a process-level registry keyed by tool name
(:func:`tool_mutates`) rather than as an attribute on the wrapped function:
FastMCP re-wraps tool callables during registration, so an attribute set here
is not guaranteed to survive onto ``Tool.fn``. The registry is the value the
dispatcher reads when it tags tools, and it is what the completeness test in
``tests/test_write_gate.py`` enumerates.

Risk tier
---------
``risk`` is the second required keyword argument: one of ``"low"``,
``"medium"``, ``"high"`` or ``"critical"`` (:data:`RISK_TIERS`, lowest first).
It says how much harm a call can do, where ``mutates`` only says whether it
changes anything. The rubric, and every placement that needed a judgment call,
is ADR 0012 (``docs/decisions/0012-every-tool-declares-a-risk-tier.md``).

It fails closed the same way ``mutates`` does: leave it out and decorating the
tool raises ``TypeError`` when the module registers; pass anything outside
:data:`RISK_TIERS` and it raises :class:`InvalidRiskTierError`. Nothing is
defaulted. ``tests/test_risk_tiers.py`` holds the consistency rules that tie
the tier to ``mutates`` and to the tool's ``destructiveHint``.

This module records the tier and exposes it (:func:`risk_of`,
:func:`tool_risks`). It enforces nothing itself; :mod:`mcp_unifi.approval`
asks the person before a ``high`` or ``critical`` call runs (ADR 0014). The
tier is not written into audit records either, so the record format (schema
``"2"``, ADR 0011) is unchanged.

Design notes
------------
* Tool bodies are ``async def`` and return JSON strings (the payload Claude
  sees). For audit we parse that string back into a structured object so the
  audit log carries dicts, not stringified JSON. If parsing fails (a tool
  returned a non-JSON sentinel for some reason) we fall back to the raw string.
* Args are scrubbed by :func:`mcp_unifi.audit.AuditLog.emit` before they hit
  the sink — sensitive keys (``passphrase``, ``api_key``, ``password``,
  ``secret``, ``token``, etc.) become ``"***"``. We do not pre-scrub here; one
  redaction pass keeps the contract in one place.
* On exception the decorator records ``success=False`` with ``error=str(exc)``
  and re-raises. The audit emit itself never blocks the exception path —
  sink errors are caught and logged inside :class:`AuditLog.emit`.
* A cancelled call (``CancelledError``, which is not an ``Exception``) is
  recorded too, as ``success=False`` with :data:`CANCELLED_ERROR`, and the
  cancellation then propagates unchanged. Every emit runs to completion even
  while the calling task is being cancelled, so cancelling a call is never a
  way to keep it out of the log.
* Latency is wall-clock milliseconds measured around the wrapped coroutine.

Tracing (optional, v0.22)
-------------------------
The same wrapper opens one OpenTelemetry span per call via
:func:`mcp_unifi.telemetry.tool_span`. This is the right seam for it: it
already knows the tool name, the declared ``mutates`` flag, the resolved
controller, and the caller's kwargs (so it can read ``dry_run``), and it
already sits on both the success and the exception path.

Tracing is off by default and OpenTelemetry is not a runtime dependency; when
it is absent the span object is a no-op and this wrapper behaves exactly as it
did before. Arguments and results are **not** put on the span. See
:mod:`mcp_unifi.telemetry` for why.

The span's ``mcp.tool.outcome`` attribute uses the same semantics as the audit
log's ``success`` field: ``"ok"`` means the tool body returned a result, and
``"error"`` means it raised or returned the error envelope (the controller
rejected the request, a composite step failed). The two records agree line for
line, and both agree with the MCP result's ``isError``. Until 0.36.0 a returned
error envelope was recorded as ``success: true``, which read a failed write as
a successful one.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Coroutine, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from types import MappingProxyType
from typing import Any, Literal, ParamSpec, TypeVar, get_args

from mcp_unifi import audit, telemetry
from mcp_unifi.responses import is_error_envelope

P = ParamSpec("P")
R = TypeVar("R")

#: A tool's declared risk tier. See ADR 0012 for the rubric.
Risk = Literal["low", "medium", "high", "critical"]

#: Every valid tier, lowest first. The position is the tier's rank, which is
#: what "at least high" means in the consistency rules and in any policy that
#: caps a client at a maximum tier.
RISK_TIERS: tuple[Risk, ...] = get_args(Risk)

#: ``{tool_name: mutates}`` for every tool decorated with :func:`audited`.
#: Populated at decoration time (i.e. when a module's ``register()`` runs).
_CLASSIFICATION: dict[str, bool] = {}

#: ``{tool_name: risk}``, populated alongside :data:`_CLASSIFICATION`.
_RISK: dict[str, Risk] = {}


class ToolClassificationConflictError(ValueError):
    """Raised when one tool name is declared twice with different classifications.

    That covers a different ``mutates`` value and a different ``risk`` tier.
    Tool names are globally unique across modules, so two conflicting
    declarations mean either a copy-paste error or a genuine name collision.
    Either way the write gate could not answer "is this tool mutating?"
    (or a policy "how risky is it?") deterministically, so we refuse at
    registration rather than pick one.
    """


class InvalidRiskTierError(ValueError):
    """Raised when ``@audited(..., risk=...)`` names a tier outside :data:`RISK_TIERS`.

    Raised at decoration time, so the module fails to register and the server
    does not start. A misspelt tier is never read as some default.
    """


def risk_rank(tier: str) -> int:
    """Return the position of ``tier`` in :data:`RISK_TIERS` (``low`` is 0).

    Raises:
        InvalidRiskTierError: ``tier`` is not one of :data:`RISK_TIERS`.
    """
    try:
        return RISK_TIERS.index(tier)
    except ValueError:
        raise InvalidRiskTierError(
            f"unknown risk tier {tier!r}; expected one of {', '.join(RISK_TIERS)}"
        ) from None


def risk_of(tool_name: str) -> Risk | None:
    """Return the declared risk tier for ``tool_name``, or ``None``.

    ``None`` means the name was never decorated. A caller enforcing a policy
    must treat that as a refusal, never as ``"low"``.
    """
    return _RISK.get(tool_name)


def tool_risks() -> Mapping[str, Risk]:
    """Return a read-only view of the whole ``{tool_name: risk}`` registry.

    The view is live (a tool registered later shows up in it) and cannot be
    written through.
    """
    return MappingProxyType(_RISK)


def tool_mutates(tool_name: str) -> bool | None:
    """Return the declared ``mutates`` flag for ``tool_name``, or ``None``.

    ``None`` means "never classified" and is treated as a hard error by
    :func:`mcp_unifi.dispatcher.register_modules` — never as "read-only".
    """
    return _CLASSIFICATION.get(tool_name)


def classified_tools() -> dict[str, bool]:
    """Return a copy of the whole ``{tool_name: mutates}`` registry."""
    return dict(_CLASSIFICATION)


_ANNOTATIONS: ContextVar[dict[str, Any] | None] = ContextVar(
    "mcp_unifi_audit_annotations", default=None
)


#: ``event_id`` of the audited call in progress, so code inside a tool body can
#: record which operation it belongs to (see :func:`current_operation_id`).
_OPERATION: ContextVar[str | None] = ContextVar("mcp_unifi_audit_operation", default=None)


#: How the call in progress was approved by a person, set by the approval gate
#: around the one run it approved (see :func:`approved_through`).
_APPROVED_BY: ContextVar[str | None] = ContextVar("mcp_unifi_audit_approved_by", default=None)


@contextmanager
def approved_through(how: str) -> Iterator[None]:
    """Mark every audited call made inside the block as approved by a person.

    The approval gate (:mod:`mcp_unifi.approval`, ADR 0014) wraps the run it
    was told yes for in this, and nothing else does. ``@audited`` reads the
    mark when the call starts and writes it to the record's ``approved_by``
    field, so the hash-chained audit log, not only the application log, shows
    which high and critical changes a person approved. The mark is reset when
    the block ends, however it ends, so it never reaches a later call.
    """
    reset = _APPROVED_BY.set(how)
    try:
        yield
    finally:
        _APPROVED_BY.reset(reset)


def current_operation_id() -> str | None:
    """The ``event_id`` the audited call in progress will be recorded under.

    A destructive preview stores this on its pending action
    (:meth:`mcp_unifi.modules.network._pending.PendingActionsRegistry.put`),
    which is what lets the later confirm be filed under the same operation.
    ``None`` outside an audited call.
    """
    return _OPERATION.get()


def continue_operation(operation_id: str | None) -> None:
    """File the audited call in progress under an earlier operation.

    ``confirm_destructive_action`` calls this with the ``operation_id`` its
    pending action recorded at preview time, so the preview record and the
    executed change share one ``operation_id``. It is recorded on the event's
    envelope, not in ``args``, and does nothing when ``operation_id`` is
    empty (a pending action queued outside an audited call) or when no
    audited call is in progress.
    """
    current = _ANNOTATIONS.get()
    if current is None or not operation_id:
        return
    current["operation_id"] = operation_id


def annotate_audit(*, controller: str | None = None, **fields: Any) -> None:
    """Correct or enrich the audit event for the tool call in progress.

    The decorator reads ``controller`` from the tool's kwargs, which is right
    for every tool that takes one. ``confirm_destructive_action`` takes only a
    token, so its event said ``default`` no matter which controller the queued
    action targeted. A tool body calls this with the controller it actually
    resolved, plus any non-secret fields that belong in ``args`` (a
    ``preview_id`` that links a confirm to its preview, the queued ``action``).
    Values here go through the same scrub as kwargs, so a sensitive key is
    still redacted. No-op outside an audited call.
    """
    current = _ANNOTATIONS.get()
    if current is None:
        return
    if controller is not None:
        current["controller"] = controller
    current.setdefault("args", {}).update(fields)


def _current_client_id() -> str | None:
    """Return the authenticated client_id for the current request, or None.

    Falls back to None on stdio, in tests without an MCP context, or when
    auth is disabled. Never raises — audit must work even if the FastMCP
    dependency surface changes shape across versions.
    """
    try:
        from fastmcp.server.dependencies import get_access_token

        token = get_access_token()
    except Exception:
        return None
    return token.client_id if token is not None else None


#: ``error`` text on the record of a call cancelled before its tool body
#: returned. The body may have sent its request already, so the record must
#: not read as "nothing happened".
CANCELLED_ERROR = (
    "call cancelled before the tool returned; the outcome at the controller is unknown "
    "(a write may already have been applied)"
)


async def _emit_to_completion(emit: Coroutine[Any, Any, Any]) -> asyncio.CancelledError | None:
    """Run one audit emit to the end even if the calling task is being cancelled.

    The emit runs as its own task, so a cancellation aimed at the tool call
    cannot interrupt the sink write halfway. ``asyncio.shield`` alone is not
    enough: an anyio cancel scope (which is how FastMCP cancels a request)
    delivers the cancellation again on every await, so the wait is retried
    until the emit has finished. The cancellation is returned rather than
    swallowed, and the caller re-raises it once the record is written.
    """
    task = asyncio.ensure_future(emit)
    cancelled: asyncio.CancelledError | None = None
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as exc:
            # Kept even when the emit finished in the same step: dropping it
            # there would let the cancelled call carry on as if nobody asked.
            cancelled = cancelled or exc
        except Exception:
            # AuditLog.emit already logs a failing sink. Anything else that
            # escapes must not replace the tool's own outcome.
            break
    return cancelled


def _coerce_result(value: Any) -> Any:
    """Best-effort decode of a tool's return value into a structured object.

    Tools return JSON strings (via :func:`format_json`). We parse them back so
    the audit log holds dicts/lists, not stringified payloads. Anything we
    cannot parse is recorded as-is.
    """
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, ValueError):
            return value
    return value


def audited(
    tool_name: str,
    *,
    mutates: bool,
    risk: Risk,
) -> Callable[[Callable[P, Awaitable[R]]], Callable[P, Awaitable[R]]]:
    """Wrap an async tool function so every call emits an audit event.

    Args:
        tool_name: The MCP tool name as registered with FastMCP. Must match
            the function name (or ``@mcp.tool(name=...)`` override) so audit
            log lines line up with what a caller actually invoked.
        mutates: Required. ``True`` when calling the tool changes state outside
            this process — controller configuration, device state (an LED, a
            reboot, a deauth), or controller-side work (a speed test). ``False``
            only when the tool is a pure read: it may call the controller, but
            leaves it exactly as it found it. Read the tool's ``Side effects:``
            docstring section and make them agree. Tools declared ``True`` are
            hidden and refused when ``MCP_UNIFI_READONLY=true``.
        risk: Required. ``"low"``, ``"medium"``, ``"high"`` or ``"critical"``,
            by the rubric in ADR 0012. A read is ``low`` or ``medium``; a
            write is at least ``medium``; a tool annotated destructive is at
            least ``high``. ``tests/test_risk_tiers.py`` checks all three.

    The wrapped function preserves its original signature, so FastMCP's schema
    introspection sees the same parameters it would for the bare function.

    Raises:
        InvalidRiskTierError: ``risk`` is not one of :data:`RISK_TIERS`.
        ToolClassificationConflictError: ``tool_name`` was already declared
            with a different ``mutates`` or ``risk``.
    """
    if not isinstance(risk, str) or risk not in RISK_TIERS:
        raise InvalidRiskTierError(
            f"tool {tool_name!r} declared risk={risk!r}; expected one of "
            f"{', '.join(RISK_TIERS)}. See docs/decisions/0012 for the rubric."
        )
    previous = _CLASSIFICATION.get(tool_name)
    if previous is not None and previous != mutates:
        raise ToolClassificationConflictError(
            f"tool {tool_name!r} was declared with mutates={previous} and again "
            f"with mutates={mutates}. Tool names must be globally unique and "
            f"carry one classification."
        )
    previous_risk = _RISK.get(tool_name)
    if previous_risk is not None and previous_risk != risk:
        raise ToolClassificationConflictError(
            f"tool {tool_name!r} was declared with risk={previous_risk!r} and again "
            f"with risk={risk!r}. Tool names must be globally unique and "
            f"carry one classification."
        )
    _CLASSIFICATION[tool_name] = mutates
    _RISK[tool_name] = risk

    def decorator(fn: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
        @wraps(fn)
        async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            # Tools are always invoked with kwargs from FastMCP's JSON
            # dispatch. Defensive: if any positional args slip through, capture
            # them under a synthetic key so they aren't silently dropped from
            # the audit envelope.
            audit_args: dict[str, Any] = dict(kwargs)
            if args:
                audit_args["_positional"] = list(args)

            controller = str(kwargs.get("controller", "default"))
            client_id = _current_client_id()
            # Read once, as the call starts: the gate's mark covers this run.
            approved_by = _APPROVED_BY.get()
            log = audit.get_audit_log()
            # Allocated before the body runs so a preview can store it on its
            # pending action; the record is written under the same id.
            event_id = log.new_event_id()
            operation_id = event_id
            annotations: dict[str, Any] = {}
            annotations_token = _ANNOTATIONS.set(annotations)
            operation_token = _OPERATION.set(event_id)

            def _apply_annotations() -> None:
                nonlocal controller, operation_id
                _ANNOTATIONS.reset(annotations_token)
                _OPERATION.reset(operation_token)
                controller = str(annotations.get("controller", controller))
                operation_id = str(annotations.get("operation_id", operation_id))
                audit_args.update(annotations.get("args", {}))

            if mutates and log.stalled:
                # A change would land on the controller and then wait on a
                # record that cannot be written (issue #292). Refuse it before
                # the body runs; the refusal is queued in order like any record.
                _ANNOTATIONS.reset(annotations_token)
                _OPERATION.reset(operation_token)
                message = (
                    f"{tool_name} changes state and the audit log is stalled: a write "
                    f"to the audit sink has not finished. No call was made to the "
                    f"controller. Read tools are unaffected; retry once the audit "
                    f"sink recovers (/health shows audit.stalled)."
                )
                await _emit_to_completion(
                    log.emit(
                        controller=controller,
                        tool=tool_name,
                        args=audit_args,
                        result=None,
                        success=False,
                        latency_ms=0.0,
                        error=message,
                        client_id=client_id,
                        denied_by=audit.DENIED_BY_AUDIT,
                        event_id=event_id,
                        operation_id=operation_id,
                        approved_by=approved_by,
                    )
                )
                raise audit.AuditStalledError(message)

            # The span wraps the audit emit as well as the tool body, so its
            # duration is the full cost of serving the call rather than just
            # the controller round trip. That is the number an SLO is written
            # against: a caller waits for both.
            with telemetry.tool_span(
                tool_name,
                mutates=mutates,
                controller=controller,
                client_id=client_id,
                dry_run=telemetry.coerce_dry_run(kwargs.get("dry_run")),
            ) as span:
                start = time.perf_counter()
                try:
                    result = await fn(*args, **kwargs)
                except asyncio.CancelledError as exc:
                    # CancelledError is a BaseException, so the handler below
                    # never saw it and a cancelled call left no record. A
                    # write may already have reached the controller by the
                    # time the cancellation lands, and a client could cancel
                    # on purpose to keep its own writes out of the log.
                    _apply_annotations()
                    span.set(telemetry.ATTR_CONTROLLER, controller)
                    latency_ms = (time.perf_counter() - start) * 1000.0
                    span.record_error(exc)
                    await _emit_to_completion(
                        log.emit(
                            controller=controller,
                            tool=tool_name,
                            args=audit_args,
                            result=None,
                            success=False,
                            latency_ms=latency_ms,
                            error=CANCELLED_ERROR,
                            client_id=client_id,
                            event_id=event_id,
                            operation_id=operation_id,
                            approved_by=approved_by,
                        )
                    )
                    raise
                except Exception as exc:
                    _apply_annotations()
                    span.set(telemetry.ATTR_CONTROLLER, controller)
                    latency_ms = (time.perf_counter() - start) * 1000.0
                    span.record_error(exc)
                    cancelled = await _emit_to_completion(
                        log.emit(
                            controller=controller,
                            tool=tool_name,
                            args=audit_args,
                            result=None,
                            success=False,
                            latency_ms=latency_ms,
                            error=str(exc),
                            client_id=client_id,
                            event_id=event_id,
                            operation_id=operation_id,
                            approved_by=approved_by,
                        )
                    )
                    if cancelled is not None:
                        raise cancelled from exc
                    raise

                _apply_annotations()
                # The span opened with the controller from kwargs; a tool
                # that resolved a different one (confirm_destructive_action)
                # said so through annotate_audit. Keep the two records equal.
                span.set(telemetry.ATTR_CONTROLLER, controller)
                latency_ms = (time.perf_counter() - start) * 1000.0
                # A body that returned the error envelope failed: the
                # controller refused, a step of a composite broke, a lookup
                # found nothing. The record and the span say so, with the
                # envelope's message, the same way the MCP result's isError does.
                recorded = _coerce_result(result)
                failure = recorded["error"] if is_error_envelope(recorded) else None
                span.set(
                    telemetry.ATTR_OUTCOME,
                    telemetry.OUTCOME_OK if failure is None else telemetry.OUTCOME_ERROR,
                )
                cancelled = await _emit_to_completion(
                    log.emit(
                        controller=controller,
                        tool=tool_name,
                        args=audit_args,
                        result=recorded,
                        success=failure is None,
                        error=failure,
                        latency_ms=latency_ms,
                        client_id=client_id,
                        event_id=event_id,
                        operation_id=operation_id,
                        approved_by=approved_by,
                    )
                )
                if cancelled is not None:
                    raise cancelled
                return result

        return wrapper

    return decorator


__all__ = [
    "CANCELLED_ERROR",
    "RISK_TIERS",
    "InvalidRiskTierError",
    "Risk",
    "ToolClassificationConflictError",
    "annotate_audit",
    "approved_through",
    "audited",
    "classified_tools",
    "continue_operation",
    "current_operation_id",
    "risk_of",
    "risk_rank",
    "tool_mutates",
    "tool_risks",
]
