"""Exception types shared by every controller client.

They lived in :mod:`mcp_unifi.clients.unifi` until the identifier validator in
:mod:`mcp_unifi.clients.ids` needed to raise one; that module is imported by
``unifi.py``, so the base class had to move out to break the cycle. The names
are still re-exported from ``mcp_unifi.clients.unifi`` for existing imports.

:func:`describe_error_body` lives here too, so every client (Network legacy
and v2, Integration, Protect, Access) describes a failed response the same way.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp_unifi.redaction import REDACTED_OUTPUT, URL_KEYS, is_sensitive, redact, url_secrets

if TYPE_CHECKING:
    import httpx

#: Longest controller message kept in an error string.
MAX_ERROR_DETAIL_CHARS = 200

#: Shortest sent secret that is masked inside error text.
MIN_MASKED_SECRET_CHARS = 4


class UniFiError(RuntimeError):
    """Raised on any non-2xx response or transport failure.

    ``status`` is the HTTP status when the controller answered, and ``None``
    for a transport failure (refused, timed out, TLS). ``detail`` is a short,
    already-redacted description of the error body (for the Network client,
    the suffix :func:`describe_error_body` produced).
    Callers that need to branch on the status (fall back on a 404, surface
    anything else) read the attribute instead of parsing the message.
    """

    status: int | None = None
    detail: str = ""
    #: True when a write failed after the request may have reached the
    #: controller, so it may have been applied. See :func:`outcome_unknown`.
    outcome_unknown: bool = False


#: Statuses a proxy in front of the Network application (UniFi OS's) answers
#: when the request may already have reached it: a bad gateway, a timeout.
GATEWAY_AMBIGUOUS_STATUSES = frozenset({502, 504})

#: Appended to the message of a write whose outcome is unknown.
OUTCOME_UNKNOWN_ADVICE = (
    " The outcome is unknown: the controller may have applied the change. Check with "
    "the matching list or get tool before retrying, or a retry could apply it twice."
)


def mark_gateway_ambiguous(error: UniFiError, method: str, status: int, *, read: bool) -> None:
    """Mark a write answered 502 or 504 by the proxy as one of unknown outcome."""
    if not read and method.upper() != "GET" and status in GATEWAY_AMBIGUOUS_STATUSES:
        error.outcome_unknown = True
        error.args = (str(error) + OUTCOME_UNKNOWN_ADVICE,)


def mark_accepted_but_unread(error: UniFiError) -> None:
    """Turn a failed read after an accepted write into an error about the write.

    On its own, "GET returned 403" tells the caller that nothing changed.
    """
    error.outcome_unknown = True
    error.args = (
        f"The write was accepted with no record in the reply, and reading the result back "
        f"failed: {error}.{OUTCOME_UNKNOWN_ADVICE}",
    )


def outcome_unknown(exc: BaseException) -> bool:
    """True when ``exc`` is a write whose request may have been applied.

    Set by :func:`mcp_unifi.clients.retry.request_with_retry` on any client's
    error class: a write that timed out or lost its connection after the
    request was sent. The caller must not treat it as "nothing happened":
    not retry it, and not roll back steps it may depend on.
    """
    return getattr(exc, "outcome_unknown", False) is True


class UniFiUnsupportedError(UniFiError):
    """Raised when the controller firmware does not expose the requested route.

    Distinct from a generic :class:`UniFiError` so callers can tell "this
    controller version cannot answer that question" apart from "the call
    failed". Both surface to the operator as an error, which is the entire
    point: an earlier version turned the 404 into ``[]``, and "no events"
    read as a quiet network while the truth was "this controller cannot show
    events". See the event-log section of :class:`UniFiClient` for the rule.
    """


def _first_str(payload: dict[str, object], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _strings_under(value: object, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, int | float) and not isinstance(value, bool):
        out.append(str(value))
    elif isinstance(value, dict):
        for item in value.values():
            _strings_under(item, out)
    elif isinstance(value, list | tuple):
        for item in value:
            _strings_under(item, out)


def sent_secrets(sent: object) -> list[str]:
    """Every value the request carried under a sensitive key, longest first.

    These are the values a controller can echo back inside free text ("invalid
    passphrase hunter2"), where key-based :func:`redact` cannot see them. Values
    shorter than :data:`MIN_MASKED_SECRET_CHARS` are skipped: masking every
    ``1`` in a message would destroy it, and no UniFi credential is that short.
    """
    found: list[str] = []

    def walk(value: object) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if is_sensitive(str(key)):
                    _strings_under(item, found)
                elif isinstance(item, str) and str(key).lower() in URL_KEYS:
                    found.extend(url_secrets(item))
                else:
                    walk(item)
        elif isinstance(value, list | tuple):
            for item in value:
                walk(item)

    walk(sent)
    unique = {v for v in found if len(v) >= MIN_MASKED_SECRET_CHARS}
    return sorted(unique, key=len, reverse=True)


def _clean(text: str, secrets: list[str]) -> str:
    """Mask echoed secrets, then bound. Masking first, so a cut cannot split one."""
    for secret in secrets:
        text = text.replace(secret, REDACTED_OUTPUT)
    return text[:MAX_ERROR_DETAIL_CHARS]


def error_fields(resp: httpx.Response, sent: object = None) -> tuple[str | None, str | None]:
    """Return ``(code, message)`` from an error body, safe to log or show.

    Only the named error fields are read, because they are what an operator
    needs and what callers match on (``api.err.MacUsed``,
    ``api.err.InvalidObject``, Integration ``code``):

    * legacy Network envelope: ``meta.msg`` (returned as the code)
    * v2 and Integration API: ``code`` and ``message``
    * Protect and Access: ``message``, ``error`` or ``detail``

    The parsed body goes through :func:`redact` first, so a record nested
    under one of those keys loses its secret fields. Then every value the
    request sent under a sensitive key (:func:`sent_secrets`) is masked
    wherever it appears in the text, and each field is cut to
    :data:`MAX_ERROR_DETAIL_CHARS`.

    Limit, stated plainly: a secret the controller holds but this request did
    not send cannot be recognised inside free text. No UniFi error message
    seen so far carries one; if one ever does, it needs its own rule here.
    """
    try:
        payload = resp.json()
    except Exception:
        return None, None
    if not isinstance(payload, dict):
        return None, None

    secrets = sent_secrets(sent)
    safe = redact(payload)
    meta = safe.get("meta")
    if isinstance(meta, dict):
        msg = _first_str(meta, ("msg",))
        if msg is not None:
            return _clean(msg, secrets), None
    code = _first_str(safe, ("code", "errorCode"))
    message = _first_str(safe, ("message", "error", "detail"))
    return (
        _clean(code, secrets) if code is not None else None,
        _clean(message, secrets) if message is not None else None,
    )


def describe_error_body(resp: httpx.Response, sent: object = None) -> str:
    """Describe an error body without pasting raw response text into a result.

    The returned suffix goes into a :class:`UniFiError` message, which reaches
    a tool result and from there an agent's context and the audit log. Raw
    body text is never copied: a controller that echoes a rejected record
    back (a WLAN with its ``x_passphrase``, a network with its VPN key) would
    otherwise hand the secret straight to the model. ``sent`` is the request's
    JSON body; see :func:`error_fields` for what is kept and what is masked.

    A body with no recognised error field (a mid-upgrade HTML page, a reverse
    proxy's own error, an echoed record) is reported by content type and size
    only. Returns ``""`` for an empty body, otherwise a string starting with
    ``": "`` or ``" ("``.
    """
    code, message = error_fields(resp, sent)
    parts = [p for p in (code, message) if p]
    if parts:
        return ": " + ": ".join(parts)
    if not resp.content:
        return ""
    content_type = resp.headers.get("content-type", "unknown")
    return f" (unrecognised body: {content_type}, {len(resp.content)} bytes)"


def parse_json_body(resp: httpx.Response, label: str, *, writes: bool = False) -> Any:
    """Parse a successful response body as JSON, or raise :class:`UniFiError`.

    A 2xx whose body is not JSON (a login page served with a 200, a reverse
    proxy's own page, a truncated reply) used to escape every client as a raw
    ``JSONDecodeError``, which no tool handler catches. ``label`` names the
    call, for example ``"UniFi GET /api/s/default/stat/sta"``.

    Like :func:`describe_error_body`, this reports the content type and size
    and never copies any of the body: an HTML page cannot be key-redacted, and
    a login page or proxy error can echo request headers.

    ``writes`` says the request could change something. Its 2xx means the
    change may have landed, so the error is marked ``outcome_unknown``.
    """
    try:
        return resp.json()
    except ValueError as exc:
        content_type = resp.headers.get("content-type", "unknown")
        error = UniFiError(
            f"{label} returned {resp.status_code} with a body that is not JSON "
            f"({content_type}, {len(resp.content)} bytes)"
            + (f".{OUTCOME_UNKNOWN_ADVICE}" if writes else "")
        )
        error.outcome_unknown = writes
        raise error from exc


__all__ = [
    "MAX_ERROR_DETAIL_CHARS",
    "MIN_MASKED_SECRET_CHARS",
    "UniFiError",
    "UniFiUnsupportedError",
    "describe_error_body",
    "error_fields",
    "parse_json_body",
    "sent_secrets",
]
