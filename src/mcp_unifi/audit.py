"""Append-only audit log for mcp-unifi tool calls.

Every tool invocation can be recorded as a single JSONL line containing the
controller name, tool, scrubbed args, success flag, latency, and (on failure)
an error message. The log is the substrate for two v1.0 features:

1. **Forensics.** "What did the LLM actually do to my gateway last Tuesday?"
   answered by ``cat audit.jsonl | jq``.
2. **Replay.** ``mcp-unifi-replay <log>`` re-issues the captured calls against
   a fresh stub (or, with explicit opt-in flags, a real controller) for
   migrations and tests.

Design notes
------------
* Public API is a single ``audit.emit(...)`` coroutine. **No decorator** in
  this step on purpose: the dispatcher refactor (Step 3 of Phase 1) will
  decide where the call sites live, and we do not want to couple the audit
  module to a transient dispatcher shape.
* A module-level singleton (``AUDIT_LOG``) is built lazily from environment
  variables on first access. Tests override it via ``set_audit_log()``.
* Records are written by one writer task, in the order :meth:`AuditLog.emit`
  was called, so concurrent tool calls cannot interleave bytes mid-line or
  fork the hash chain. A caller waits for its own record at most
  :data:`WRITE_BOUND_SECONDS` (issue #292); see :class:`AuditLog`.
* Secret scrubbing is a recursive walk that redacts any dict key matching a
  small set of well-known sensitive names (case-insensitive substring match
  against the registered patterns). Values become the literal string
  ``"***"``; structure is preserved so the log shape stays stable.

Correlation and tamper evidence (schema ``"2"``)
------------------------------------------------
* Every record carries a unique ``event_id`` and an ``operation_id``. A plain
  call's ``operation_id`` is its own ``event_id``. A destructive preview
  stores its ``event_id`` on the pending action, and the later
  ``confirm_destructive_action`` record carries that same value as its
  ``operation_id``, so ``jq 'select(.operation_id == "...")'`` returns the
  preview and the executed change together, in order.
* Every record carries ``prev_hash`` and ``hash`` (see
  :mod:`mcp_unifi.audit_chain`). The writer seals each record immediately
  before writing it, after redaction, so the hash covers exactly what is
  written and two concurrent calls cannot fork the chain. The head hash is kept in memory;
  the file sink's last line is read once, on the first write after start.
* ``mcp-unifi-audit-verify`` walks a file and reports the first broken link.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import logging.handlers
import os
import stat
import sys
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from mcp_unifi import audit_chain

logger = logging.getLogger("mcp_unifi.audit")


# ---------------------------------------------------------------------------
# Secret scrubbing
# ---------------------------------------------------------------------------

# The redaction rules now live in mcp_unifi.redaction, which is shared with
# the tool **output** path. They used to live here, which is precisely why the
# read path leaked: redaction was scoped to auditing instead of to every
# emitter. Re-exported so existing importers of `audit.scrub` keep working.
from mcp_unifi.redaction import (  # noqa: E402
    REDACTED,
    SENSITIVE_KEY_PATTERNS,
    scrub,
)

# ---------------------------------------------------------------------------
# Event envelope
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class AuditEvent:
    """Single audit record. Serialised as one JSON line per emit."""

    ts: str
    controller: str
    tool: str
    args: dict[str, Any]
    result: Any
    success: bool
    latency_ms: float
    error: str | None = None
    #: The authenticated client_id that issued this call, when HTTP transport
    #: auth is enabled (v0.9.0+). ``None`` on stdio or when auth is disabled.
    #: Replay tools tolerate older logs missing this field via the dataclass
    #: default, so schema stays at "1".
    client_id: str | None = None
    #: Which control refused this call before it ever reached the tool body
    #: (v0.21.0+): ``"readonly"`` for the write gate, ``"scope"`` for
    #: per-client module scoping, ``"schema"`` for an argument the tool's
    #: input schema refused, ``"approval"`` for a high or critical call the
    #: person did not approve (ADR 0014). ``None`` on every call that was actually
    #: dispatched, so ``jq 'select(.denied_by)'`` isolates exactly the
    #: attempts that were blocked.
    #:
    #: This is a separate field rather than a convention on ``error``
    #: because ``success: false`` already means three different things in
    #: this log — the tool raised, the controller returned an error, or the
    #: call was never made. Only the third is a security event, and only
    #: this field distinguishes it without parsing prose. Replay reads it
    #: to skip refused calls instead of re-issuing them.
    denied_by: str | None = None
    #: Unique id of this record (schema 2+). ``None`` only on records parsed
    #: from a log written before schema 2.
    event_id: str | None = None
    #: Groups the records that make up one change (schema 2+). Equal to
    #: ``event_id`` for a plain call. A ``confirm_destructive_action`` record
    #: carries the ``event_id`` of the preview it executed.
    operation_id: str | None = None
    #: How a person approved this call before it ran: ``"elicitation"`` when
    #: the approval gate asked through the client and got an explicit yes
    #: (ADR 0014). ``None`` on every call nobody was asked about: reads, low
    #: and medium tools, dry runs, previews, and everything in token mode.
    #: Absent from records written before the field existed, which reads the
    #: same way. An envelope field, not a key in ``args``, so replay never
    #: passes it back to the tool.
    approved_by: str | None = None
    #: Set only on a record that begins a new hash-chain segment, naming why
    #: (``audit_chain.CHAIN_START_*``). ``None`` on a record that continues one.
    chain_start: str | None = None
    #: ``hash`` of the record before this one, or the genesis value.
    prev_hash: str | None = None
    #: SHA-256 over this record without ``hash``. See :mod:`mcp_unifi.audit_chain`.
    hash: str | None = None
    # Schema version. Bump when the envelope shape changes so replay can
    # reject incompatible logs cleanly. "2" added the ids and the hash chain;
    # every field it added has a default, so schema-1 lines still parse.
    schema: str = field(default=audit_chain.CHAINED_SCHEMA)

    def to_json(self) -> str:
        # No fallback: the record is hashed by now, so a value rewritten here
        # would no longer match its hash. ``emit`` keeps such values out.
        return json.dumps(asdict(self), default=str, sort_keys=True, allow_nan=False)


def _utc_now_iso() -> str:
    """ISO 8601 UTC timestamp with explicit ``Z`` suffix."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ---------------------------------------------------------------------------
# Sinks
# ---------------------------------------------------------------------------


class Sink(Protocol):
    """Where an audit event ultimately lands.

    Sinks must be safe to call concurrently: the audit log holds a lock
    around each ``write`` so implementations can keep their internal logic
    straightforward.
    """

    async def write(self, event: AuditEvent) -> None: ...

    async def aclose(self) -> None: ...


class FileSink:
    """Append-only JSONL sink. Creates parent directories as needed.

    It is the one sink that can read back what it wrote, so it is the one that
    continues the hash chain across restarts (:meth:`resume_chain`). It never
    rewrites an existing line.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        #: True while the last write by this sink landed whole, so the file is
        #: known to end in a newline.
        self._tail_ok = False

    @property
    def path(self) -> Path:
        return self._path

    async def write(self, event: AuditEvent) -> None:
        # The outer audit log holds the lock. File open/write/fsync/close
        # inside one call is cheap and yields a simple crash-safety story:
        # once ``emit`` returns, the line is durable on the underlying
        # storage (subject to disk-level write barriers).
        line = event.to_json() + "\n"
        await asyncio.to_thread(self._append, line)

    def _append(self, line: str) -> None:
        # Runs under the audit lock. On this sink's first write, and after a
        # write that failed, a file that does not end in a newline (a crash or a
        # full disk cut the last write off mid-line, or an editor dropped the
        # final newline) gets one first. Otherwise the
        # new record would be fused onto that last line and lost to every
        # reader. resume_from_file reads the same last line either way, so the
        # chain decision and the write agree.
        prefix = "" if self._tail_ok else self._newline_if_unterminated()
        self._tail_ok = False
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(prefix + line)
            fh.flush()
            os.fsync(fh.fileno())
        self._tail_ok = True

    def _newline_if_unterminated(self) -> str:
        """``"\\n"`` when the file's last byte is not a newline, else ``""``.

        Never raises: a read this sink cannot do must never stop a record
        being written. A path that is not a regular file (a pipe such as a
        piped ``/dev/stdout``, a character device) is a stream with no last
        line to repair and is never opened for reading, because opening a pipe
        to read can block. A regular file that cannot be read (mode 0200)
        gets a newline: at worst one blank line, which every reader skips.
        """
        try:
            mode = self._path.stat().st_mode
        except FileNotFoundError:
            return ""
        except OSError:
            return "\n"
        if not stat.S_ISREG(mode):
            return ""
        try:
            with self._path.open("rb") as fh:
                fh.seek(0, os.SEEK_END)
                if fh.tell() == 0:
                    return ""
                fh.seek(-1, os.SEEK_END)
                return "" if fh.read(1) == b"\n" else "\n"
        except FileNotFoundError:
            return ""
        except OSError:
            return "\n"

    async def resume_chain(self) -> audit_chain.ChainResume:
        """Where the chain continues: the ``hash`` on the file's last line.

        Reads only the tail of the file, once, before this process's first
        write. Never raises; see :func:`mcp_unifi.audit_chain.resume_from_file`.
        """
        return await asyncio.to_thread(audit_chain.resume_from_file, self._path)

    async def aclose(self) -> None:
        return None


class StdoutSink:
    """Sink that writes one JSON line per event to stdout.

    Useful for container deployments that ship logs via Docker's logging
    driver. Note: do **not** combine with the stdio MCP transport, which
    also uses stdout.
    """

    async def write(self, event: AuditEvent) -> None:
        await asyncio.to_thread(self._write, event.to_json())

    @staticmethod
    def _write(line: str) -> None:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    async def aclose(self) -> None:
        return None


def _syslog_address(value: str) -> str | tuple[str, int]:
    """``host:port`` as the pair ``SysLogHandler`` needs; anything else is a socket path."""
    host, colon, port = value.rpartition(":")
    if not colon or not host or "/" in host or not (port.isascii() and port.isdigit()):
        return value
    if int(port) > 65535:
        return value
    return host.removeprefix("[").removesuffix("]"), int(port)


def _reraise(record: logging.LogRecord) -> None:
    """``Handler.handleError`` that raises the failure ``emit`` is handling."""
    failure = sys.exc_info()[1]
    if failure is not None:
        raise failure


class SyslogSink:
    """Sink that emits via the stdlib ``SysLogHandler`` to syslog.

    Each event becomes one syslog message at INFO. Production operators who
    already centralise via rsyslog/journald can route the ``mcp_unifi.audit``
    facility wherever they like.
    """

    def __init__(self, address: str | tuple[str, int] = "/dev/log") -> None:
        self._address = address
        self._handler: logging.Handler | None = None
        self._logger = logging.getLogger("mcp_unifi.audit.syslog")
        # Avoid double-routing through the root logger; this logger is a
        # dedicated transport, not a diagnostic.
        self._logger.propagate = False
        self._logger.setLevel(logging.INFO)
        # A host name that does not resolve yet must not fail the tool call that
        # builds the sink: each write tries again, and says so when it fails.
        with contextlib.suppress(OSError):
            self._open()

    def _open(self) -> None:
        handler = logging.handlers.SysLogHandler(address=self._address)
        handler.setFormatter(logging.Formatter("%(message)s"))
        # The stdlib handler prints a failed send to stderr and returns, so a
        # record that went nowhere (no /dev/log in a container) counted as
        # written. Raised, it takes the path of every other failed write.
        handler.handleError = _reraise  # type: ignore[method-assign]
        self._handler = handler
        self._logger.addHandler(handler)

    async def write(self, event: AuditEvent) -> None:
        await asyncio.to_thread(self._write, event.to_json())

    def _write(self, line: str) -> None:
        if self._handler is None:
            self._open()
        self._logger.info(line)

    async def aclose(self) -> None:
        if self._handler is None:
            return
        self._handler.close()
        self._logger.removeHandler(self._handler)


# ---------------------------------------------------------------------------
# Audit log facade
# ---------------------------------------------------------------------------

ENV_SINK = "MCP_UNIFI_AUDIT_SINK"
ENV_PATH = "MCP_UNIFI_AUDIT_PATH"
ENV_SYSLOG_ADDRESS = "MCP_UNIFI_AUDIT_SYSLOG_ADDRESS"

DEFAULT_PATH = "./audit.jsonl"
VALID_SINKS: frozenset[str] = frozenset({"file", "stdout", "syslog"})


def _new_event_id() -> str:
    """A fresh record id: 32 lowercase hex characters of a UUID4."""
    return uuid.uuid4().hex


#: How long a caller waits for its own record before going on without it, and
#: how long one write may run before the log counts as stalled. A healthy
#: append plus fsync takes milliseconds; this is for storage that has hung.
WRITE_BOUND_SECONDS = 10.0

#: Records allowed to wait behind a stalled write. Past this they are dropped,
#: and the drop is left in the chain as a gap (see :class:`AuditLog`).
MAX_BACKLOG = 1000

#: Serialised bytes allowed to wait, the same way. A record can be megabytes
#: (a camera snapshot), so a count alone would not bound memory: the Helm
#: chart's limit is 256 MiB.
MAX_BACKLOG_BYTES = 32 * 1024 * 1024

#: Called once with a record's outcome: ``None`` once it is written, else the
#: exception (a sink failure, a cancelled write, :class:`AuditDroppedError`).
OnWritten = Callable[[BaseException | None], None]


class AuditWriteTimeoutError(TimeoutError):
    """A record was not written within the bound. It is still queued, in order."""


class AuditDroppedError(RuntimeError):
    """A record was dropped because the backlog behind a stalled write is full."""


class _Gap:
    """A run of records dropped from a full backlog, kept in their place in order."""

    __slots__ = ("count",)

    def __init__(self) -> None:
        self.count = 1


# ---------------------------------------------------------------------------
# What a record may hold
# ---------------------------------------------------------------------------

#: Deepest nesting a record keeps a value for.
MAX_RECORD_DEPTH = 256
#: Longest single string a record keeps before it is cut. One just over it stays
#: whole when the note left by a cut would make it longer.
MAX_RECORD_STRING = 16_384
#: Longest ``args`` or ``result``, as JSON characters, once strings are cut.
MAX_RECORD_CHARS = 262_144
#: Longest ``error``, and longest ``controller`` or ``tool`` name.
MAX_RECORD_ERROR = 4096
MAX_RECORD_LABEL = 256
#: Starts the note left where a string was cut. Replay skips a record with one.
CUT_MARKER = "[cut by the audit log:"
#: Where strings are cut when ``args`` is still too long: shorter each time.
#: The last one keeps an id, a UUID or a MAC address whole.
_STRING_LIMITS = (MAX_RECORD_STRING, 1024, 128, 40)
#: Longest list of argument names in the note on what was left out.
_MAX_NAMES = 512
_UNWRITABLE = (
    "not recorded: nested too deeply, or holding a number that is too long or not finite "
    "(NaN, Infinity)"
)


def _depth(value: Any) -> int:
    """Nesting depth of ``value``, counted without recursion.

    Holds one iterator per open level, not one entry per item: a backup can
    hold millions of items.
    """
    deepest, stack = 0, [iter((value,))]
    while stack and deepest <= MAX_RECORD_DEPTH:
        for item in stack[-1]:
            deepest = max(deepest, len(stack))
            if isinstance(item, Mapping):
                stack.append(iter(item.values()))
                break
            if isinstance(item, list | tuple):
                stack.append(iter(item))
                break
        else:
            stack.pop()
    return deepest


def is_recordable(value: Any) -> bool:
    """True when the recursive scrubbers can take ``value`` and it can be written as JSON.

    Nesting past :data:`MAX_RECORD_DEPTH` exhausts the scrubbers, an integer
    past Python's digit limit cannot be written, and ``NaN`` and the
    infinities are not JSON: strict parsers reject the whole line.
    """
    try:
        if _depth(value) > MAX_RECORD_DEPTH:
            return False
        json.dumps(value, default=str, allow_nan=False)
    except (ValueError, TypeError, RecursionError):
        return False
    return True


def controller_label(arguments: Mapping[str, Any]) -> str:
    """The controller a call named, as text that is safe to put on a record."""
    value = arguments.get("controller", "default")
    if not isinstance(value, str):
        return "(not a string)"
    return value[:MAX_RECORD_LABEL]


def recordable(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The arguments, with a note in place of each one no record could hold.

    Only the argument :func:`is_recordable` refuses is replaced, so the record
    still names what the call was about. ``_arguments`` marks the record as
    incomplete; replay skips it.
    """
    if is_recordable(arguments):
        return dict(arguments)
    kept = {k: v if is_recordable({k: v}) else _UNWRITABLE for k, v in arguments.items()}
    if "controller" in kept:
        kept["controller"] = controller_label(arguments)
    return {**kept, "_arguments": _UNWRITABLE}


def _cut(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    cut = f"{text[:limit]}{CUT_MARKER} {len(text)} characters, sha256 {digest}]"
    # The note is longer than a short name, and a cut must save room.
    return cut if len(_as_json(cut)) < len(_as_json(text)) else text


def _cut_strings(value: Any, limit: int = MAX_RECORD_STRING) -> Any:
    if isinstance(value, str):
        return _cut(value, limit)
    if isinstance(value, dict):
        return {_cut_strings(k, limit): _cut_strings(v, limit) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_cut_strings(item, limit) for item in value]
    return value


def _as_json(value: Any) -> str:
    return json.dumps(value, default=str, allow_nan=False)


def _too_long(text: str, limit: int) -> str:
    digest = hashlib.sha256(text.encode("ascii")).hexdigest()
    return f"{len(text)} characters as JSON, over {limit}; sha256 {digest}"


def fit_arguments(arguments: Mapping[str, Any], limit: int = MAX_RECORD_CHARS) -> dict[str, Any]:
    """Recordable ``arguments``, cut to ``limit`` JSON characters.

    Long strings are cut first, shorter each time. If that is not enough the
    longest arguments are left out and named in ``_arguments``, so a short
    one, such as the id of what the call changes, is kept. The shortest of
    those, when it is an object, keeps its own short fields the same way.
    """
    return _fit(arguments, limit, inner=True)


def _fit(arguments: Mapping[str, Any], limit: int, *, inner: bool) -> dict[str, Any]:
    kept: dict[str, Any] = {}
    text = ""
    for longest in _STRING_LIMITS:
        kept = dict(_cut_strings(dict(arguments), longest))
        text = _as_json(kept)
        if len(text) <= limit:
            return kept
    sizes = {name: len(_as_json({name: value})) for name, value in kept.items()}
    room = limit - 2 * _MAX_NAMES
    fitted: dict[str, Any] = {}
    whole: set[str] = set()
    for name in sorted(kept, key=lambda name: sizes[name]):
        if sizes[name] > room:
            # One level down only, so the work stays a few passes over the call.
            value = arguments.get(name)
            if inner and isinstance(value, dict) and room > 4 * _MAX_NAMES:
                fitted[name] = _fit(value, room - len(_as_json({name: {}})), inner=False)
            break
        room -= sizes[name]
        fitted[name] = kept[name]
        whole.add(name)
    left_out = ", ".join(name for name in kept if name not in whole)
    if len(_as_json(left_out)) > _MAX_NAMES:
        left_out = f"{len(kept) - len(whole)} arguments"
    return {**fitted, "_arguments": f"not recorded in full: {left_out} ({_too_long(text, limit)})"}


def _bounded_result(result: Any) -> Any:
    """``result`` scrubbed and cut for a record, or a note saying why it is not kept."""
    if not is_recordable(result):
        return {"_result": _UNWRITABLE}
    kept = _cut_strings(scrub(result))
    text = _as_json(kept)
    if len(text) <= MAX_RECORD_CHARS:
        return kept
    return {"_result": f"not recorded: {_too_long(text, MAX_RECORD_CHARS)}"}


class AuditLog:
    """Async-safe audit emitter with a swappable sink.

    It owns the head of the hash chain. One writer task, started on demand,
    takes records in the order :meth:`emit` queued them, seals each into the
    chain and writes it. Nothing else touches the head or the sink, so the
    order of the file is the order of the calls.

    Bounded failure (issue #292). A sink write that never returns (a hung NFS
    mount, a stdout pipe nobody drains) is never cancelled: cancelling an
    in-flight ``to_thread`` append would let it land later, out of chain
    order. Instead:

    * :meth:`emit` waits for its own record at most ``write_bound`` seconds,
      then logs an ERROR and returns. The record stays queued and is written
      in its place if the sink recovers.
    * While one write has run longer than ``write_bound``, :attr:`stalled` is
      true: :meth:`emit` queues and returns without waiting, and
      :class:`mcp_unifi.scoping.AuditStallMiddleware` refuses every tool that
      changes state before it reaches the controller (also while the backlog
      is full, :attr:`unavailable`) (``denied_by:
      "audit"``). Before this, such a call made its change and then hung
      waiting for the log, so the caller could retry a change that had
      already happened. Reads still run.
    * At most ``max_backlog`` records wait. Past that a record is dropped with
      an ERROR, and the writer moves the chain head past it without writing,
      so the next record that lands reads as a gap to ``mcp-unifi-audit-verify``.
    * The writer takes a record off the queue before writing it. A write cut
      off by the event loop closing may or may not land; it is never written
      a second time. :func:`drain_on_shutdown` writes the backlog when the
      server stops, unless a write hangs past the bound, and logs an ERROR naming how many
      records were never written: those leave no gap in the file.

    A sink that raises (disk full, permission denied) is not a stall: the
    failure is logged, the head still advances (the record reads as missing),
    and calls carry on. That is unchanged.

    Args:
        sink: Where records go.
        id_factory: Makes ``event_id`` values. Tests inject a deterministic
            one; the default is a UUID4 in hex.
        client_id_override: When set, every record carries this ``client_id``
            whatever the caller passed. ``mcp-unifi-replay`` marks its records
            this way. It has to happen here, before the record is hashed: a
            sink that changed a field after sealing would break the chain.
        write_bound: See :data:`WRITE_BOUND_SECONDS`.
        max_backlog: See :data:`MAX_BACKLOG`.
    """

    def __init__(
        self,
        sink: Sink,
        *,
        id_factory: Callable[[], str] | None = None,
        client_id_override: str | None = None,
        write_bound: float = WRITE_BOUND_SECONDS,
        max_backlog: int = MAX_BACKLOG,
        max_backlog_bytes: int = MAX_BACKLOG_BYTES,
    ) -> None:
        self._sink = sink
        self._new_id = id_factory or _new_event_id
        self._client_id_override = client_id_override
        self._write_bound = write_bound
        self._max_backlog = max_backlog
        self._max_backlog_bytes = max_backlog_bytes
        self._waiting_bytes = 0
        #: ``hash`` of the last record this process sealed. ``None`` until the
        #: first write, which resumes it from the sink.
        self._head: str | None = None
        self._queue: deque[
            tuple[AuditEvent, asyncio.Future[BaseException | None], OnWritten | None, int] | _Gap
        ] = deque()
        self._waiting = 0
        self._dropped = 0
        self._writer: asyncio.Task[None] | None = None
        #: ``time.monotonic()`` when the write in progress started, else None.
        self._writing_since: float | None = None
        self._chain_start: str | None = None

    @property
    def sink(self) -> Sink:
        return self._sink

    @property
    def stalled(self) -> bool:
        """True while one write has run longer than the bound."""
        since = self._writing_since
        return since is not None and time.monotonic() - since >= self._write_bound

    @property
    def unavailable(self) -> bool:
        """True when a new record may not be written: stalled, or the backlog is full.

        A sink that finishes every write within the bound can still fall
        behind the call rate; once the backlog is full a record is dropped, so
        a change made then would have no record either. Changes are refused
        a tenth short of full, so calls already running can still queue theirs.
        """
        return (
            self.stalled
            or self._waiting >= self._max_backlog - self._max_backlog // 10
            or self._waiting_bytes >= self._max_backlog_bytes - self._max_backlog_bytes // 10
        )

    def status(self) -> dict[str, Any]:
        """Runtime state for ``/health``: stalled, records waiting, records dropped."""
        return {
            "stalled": self.stalled,
            "backlog": self._waiting,
            "backlog_bytes": self._waiting_bytes,
            "dropped": self._dropped,
        }

    def new_event_id(self) -> str:
        """Allocate an ``event_id`` before the record exists.

        The audit decorator does this when a tool call starts, so a preview
        can store its own id on the pending action before its record is
        written. Pass the value back to :meth:`emit` as ``event_id``.
        """
        return self._new_id()

    async def _resume(self) -> audit_chain.ChainResume:
        resume = getattr(self._sink, "resume_chain", None)
        if resume is None:
            # stdout and syslog cannot be read back, so each process start
            # begins a segment of its own.
            return audit_chain.ChainResume(
                audit_chain.GENESIS_HASH, audit_chain.CHAIN_START_PROCESS_START
            )
        result: audit_chain.ChainResume = await resume()
        return result

    async def _start_chain(self) -> None:
        """Read where the chain continues, once. Runs in the writer."""
        if self._head is not None:
            return
        try:
            start = await self._resume()
        except Exception:
            logger.exception("audit chain could not be resumed; starting a new segment")
            start = audit_chain.ChainResume(
                audit_chain.GENESIS_HASH, audit_chain.CHAIN_START_UNREADABLE_LOG
            )
        self._head = start.prev_hash
        self._chain_start = start.chain_start

    async def _seal(self, event: AuditEvent) -> None:
        """Link ``event`` to the chain and hash it. Runs in the writer."""
        if self._head is None:
            await self._start_chain()
            event.chain_start = self._chain_start
        event.prev_hash = self._head
        # Hash the record as it will read back from the file, and keep those
        # values on the event, so the line the sink writes is exactly the
        # material that was hashed (plus ``hash`` itself).
        material = audit_chain.normalize({k: v for k, v in asdict(event).items() if k != "hash"})
        event.args = material["args"]
        event.result = material["result"]
        event.hash = audit_chain.record_hash(material)
        # Advanced whether or not the sink write then succeeds: a record that
        # was sealed but never landed shows up to the verifier as a missing
        # record, instead of vanishing without a trace.
        self._head = event.hash

    async def _skip(self, gap: _Gap) -> None:
        """Move the head past records dropped from a full backlog."""
        await self._start_chain()
        logger.error(
            "%d audit record(s) were dropped while the audit sink was stalled; "
            "the next record will read as a gap to mcp-unifi-audit-verify",
            gap.count,
        )
        self._head = audit_chain.record_hash({"dropped": gap.count, "prev_hash": self._head})

    async def _write_one(self, event: AuditEvent) -> BaseException | None:
        try:
            await self._seal(event)
        except Exception:  # pragma: no cover - defensive only
            logger.exception(
                "audit record could not be sealed into the hash chain",
                extra={"controller": event.controller, "tool": event.tool},
            )
        try:
            await self._sink.write(event)
        except Exception as exc:
            logger.exception(
                "audit sink write failed",
                extra={"controller": event.controller, "tool": event.tool},
            )
            return exc
        return None

    @staticmethod
    def _settle(
        done: asyncio.Future[BaseException | None],
        on_written: OnWritten | None,
        outcome: BaseException | None,
    ) -> None:
        if on_written is not None:
            try:
                on_written(outcome)
            except Exception:
                logger.exception("an audit on_written callback failed")
        # A future from an event loop that has since closed has nobody waiting.
        if not done.done() and not done.get_loop().is_closed():
            done.set_result(outcome)

    async def _drain(self) -> None:
        """The writer: seal and write queued records in order until none are left.

        Each record leaves the queue before its write starts, so a write that
        is cut off (the event loop closing under it) is never written again.
        """
        try:
            while self._queue:
                item = self._queue.popleft()
                self._writing_since = time.monotonic()
                try:
                    if isinstance(item, _Gap):
                        await self._skip(item)
                        continue
                    event, done, on_written, size = item
                    try:
                        outcome = await self._write_one(event)
                    except asyncio.CancelledError:
                        # The event loop is closing under a write that may still
                        # land from its thread. Its outcome is unknown, so
                        # ``on_written`` is not told either way: a caller that
                        # retried would write it twice.
                        self._waiting -= 1
                        self._waiting_bytes -= size
                        self._settle(done, None, None)
                        raise
                    self._waiting -= 1
                    self._waiting_bytes -= size
                    self._settle(done, on_written, outcome)
                finally:
                    self._writing_since = None
        finally:
            if self._writer is asyncio.current_task():
                self._writer = None

    def _ensure_writer(self, loop: asyncio.AbstractEventLoop) -> None:
        writer = self._writer
        if writer is None or writer.done() or writer.get_loop().is_closed():
            # Its own task, not a child of the caller: a cancelled tool call
            # must never cancel a write in progress.
            self._writer = loop.create_task(self._drain())

    def _enqueue(
        self, event: AuditEvent, on_written: OnWritten | None
    ) -> asyncio.Future[BaseException | None] | None:
        """Queue ``event`` for the writer, or drop it if the backlog is full."""
        loop = asyncio.get_running_loop()
        # Roughly its written size: unsorted, because before sealing normalises
        # it a record can mix integer and string keys, which cannot be sorted.
        # A record bigger than the byte budget is still taken when nothing waits.
        try:
            size = len(_as_json(asdict(event)))
        except Exception:  # never let an estimate fail a call; the writer logs it
            size = 0
        over_bytes = self._waiting and self._waiting_bytes + size > self._max_backlog_bytes
        if self._waiting >= self._max_backlog or over_bytes:
            self._dropped += 1
            tail = self._queue[-1] if self._queue else None
            if isinstance(tail, _Gap):
                tail.count += 1
            else:
                self._queue.append(_Gap())
            self._ensure_writer(loop)
            logger.error(
                "audit backlog is full (%d records waiting behind a stalled write); "
                "dropped the record of %s",
                self._waiting,
                event.tool,
                extra={"controller": event.controller, "tool": event.tool},
            )
            if on_written is not None:
                on_written(AuditDroppedError(f"the record of {event.tool} was dropped"))
            return None
        done: asyncio.Future[BaseException | None] = loop.create_future()
        self._queue.append((event, done, on_written, size))
        self._waiting += 1
        self._waiting_bytes += size
        self._ensure_writer(loop)
        return done

    async def emit(
        self,
        controller: str,
        tool: str,
        args: dict[str, Any],
        result: Any,
        success: bool,
        latency_ms: float,
        error: str | None = None,
        client_id: str | None = None,
        denied_by: str | None = None,
        event_id: str | None = None,
        operation_id: str | None = None,
        *,
        approved_by: str | None = None,
        raise_errors: bool = False,
        on_written: OnWritten | None = None,
    ) -> AuditEvent:
        """Record a single tool invocation, or a refusal to make one.

        Args are scrubbed before serialisation; the live arg dict the caller
        passed is not mutated. The returned :class:`AuditEvent` is convenient
        for tests that want to assert on the envelope without re-parsing the
        sink output.

        ``event_id`` defaults to a fresh id (see :meth:`new_event_id`) and
        ``operation_id`` defaults to the ``event_id``, so a caller that knows
        nothing about correlation, such as the scope and write gates in
        :mod:`mcp_unifi.scoping`, still writes a complete record.

        Returns once the record is written, or after the write bound. Sink
        failures and an unfinished write are logged and swallowed: an
        audit-log outage must never break a tool call.

        ``raise_errors=True`` is for a caller that is not serving a tool call
        and must know whether the record landed (the approval gate's recorder
        of abandoned questions, ADR 0014). It re-raises a sink failure, raises
        :class:`AuditDroppedError` for a record the full backlog dropped, and
        :class:`AuditWriteTimeoutError` for one still queued behind a stalled
        write. A queued record is written in its place later, so the caller
        must not emit it again. ``on_written`` learns the final outcome
        whenever it comes (see :data:`OnWritten`).

        While the log is :attr:`stalled` the record is queued and this
        returns at once: waiting out the bound behind a write already known
        to be stuck would only slow every call down.
        """
        eid = event_id or self._new_id()
        kept_args = fit_arguments(scrub(recordable(args)))
        kept_result = _bounded_result(result)
        controller = _cut(controller, MAX_RECORD_LABEL)
        tool = _cut(tool, MAX_RECORD_LABEL)
        error = None if error is None else _cut(error, MAX_RECORD_ERROR)
        event = AuditEvent(
            ts=_utc_now_iso(),
            controller=controller,
            tool=tool,
            args=kept_args,
            result=kept_result,
            success=success,
            latency_ms=round(latency_ms, 3),
            error=error,
            client_id=self._client_id_override or client_id,
            denied_by=denied_by,
            event_id=eid,
            operation_id=operation_id or eid,
            approved_by=approved_by,
        )
        done = self._enqueue(event, on_written)
        if done is None:
            if raise_errors:
                raise AuditDroppedError(f"audit backlog full; the record of {tool} was dropped")
            return event
        if self.stalled:
            if raise_errors:
                raise AuditWriteTimeoutError(
                    f"the audit log is stalled; the record of {tool} is queued"
                )
            return event
        try:
            outcome = await asyncio.wait_for(asyncio.shield(done), self._write_bound)
        except TimeoutError:
            logger.error(
                "audit record of %s was not written within %gs; it stays queued and "
                "will be written in order if the sink recovers",
                tool,
                self._write_bound,
                extra={"controller": controller, "tool": tool},
            )
            if raise_errors:
                raise AuditWriteTimeoutError(
                    f"the record of {tool} was not written within {self._write_bound}s"
                ) from None
            return event
        if outcome is not None and raise_errors:
            raise outcome
        return event

    async def drain(self) -> None:
        """Write what is queued. The log stays usable.

        Keeps waiting while writes finish, and stops once one write runs past
        the bound: a slow sink drains, a hung one does not hold shutdown.
        """
        while (writer := self._writer) is not None and not writer.done() and not self.stalled:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(writer), self._write_bound)
        if self._waiting:
            logger.error(
                "audit log stopped with %d record(s) never written; if the process exits "
                "now they are lost and leave no gap in the file",
                self._waiting,
            )

    async def aclose(self) -> None:
        """:meth:`drain`, then close the sink unless a write is still blocked on it."""
        await self.drain()
        if self._writing_since is not None:
            # A write is still blocked in its thread. Closing the sink now could
            # wait on the same lock (the syslog handler's), so leave it open.
            return
        await self._sink.aclose()


# ---------------------------------------------------------------------------
# Module-level singleton (lazy)
# ---------------------------------------------------------------------------

_AUDIT_LOG: AuditLog | None = None

#: What :func:`check_configured_sink` found at startup, served on ``/health``.
_SINK_STATUS: dict[str, Any] | None = None


def _configured_sink_name(e: Mapping[str, str]) -> str:
    sink_name = (e.get(ENV_SINK) or "file").strip().lower()
    if sink_name not in VALID_SINKS:
        raise ValueError(f"{ENV_SINK}={sink_name!r} is not one of {sorted(VALID_SINKS)}")
    return sink_name


def _build_sink_from_env(env: dict[str, str] | None = None) -> Sink:
    e = env if env is not None else os.environ
    sink_name = _configured_sink_name(e)
    if sink_name == "stdout":
        return StdoutSink()
    if sink_name == "syslog":
        return SyslogSink(address=_syslog_address(e.get(ENV_SYSLOG_ADDRESS, "/dev/log")))
    return FileSink(path=e.get(ENV_PATH) or DEFAULT_PATH)


def _file_is_appendable(path: Path) -> bool:
    """Whether the file sink could append to ``path``, found by doing what it does.

    Opens the file for append (creating it, and its parent directories, just
    as :class:`FileSink` would on the first call) and writes nothing. A
    permission check alone would miss a read-only filesystem.
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8"):
            pass
    except OSError:
        return False
    return True


def check_configured_sink(
    *, transport: str, env: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Check the configured audit sink at startup and record its state for ``/health``.

    The sink used to be built on the first tool call, so a configuration
    error surfaced there instead of at boot. Two cases now fail startup, and
    both already broke every call or the transport:

    * an unknown ``MCP_UNIFI_AUDIT_SINK`` (a typo such as ``files``), with
      the same message every tool call used to fail with;
    * the stdout sink combined with the stdio transport, which would write
      audit lines into the JSON-RPC stream.

    A file sink that cannot be written does NOT fail startup. That is the
    default ``./audit.jsonl`` on a read-only root filesystem, which is what
    the shipped compose file and Helm chart run, so refusing would take down
    deployments that boot today. Instead one ERROR names the path and the
    fix, and ``/health`` reports ``writable: false``. Tool calls keep working
    and each failed write is still logged by :meth:`AuditLog.emit`.

    Returns the summary ``/health`` serves: the sink name, and for the file
    sink whether it could be written at startup. Never the path, since
    ``/health`` answers unauthenticated.
    """
    global _SINK_STATUS
    e = env if env is not None else os.environ
    sink_name = _configured_sink_name(e)
    if sink_name == "stdout" and transport == "stdio":
        raise ValueError(
            f"{ENV_SINK}=stdout cannot be used with MCP_TRANSPORT=stdio: the stdio "
            f"transport owns stdout for its JSON-RPC stream, and audit lines written "
            f"there would corrupt it. Use {ENV_SINK}=file (with {ENV_PATH}) or "
            f"{ENV_SINK}=syslog."
        )
    status: dict[str, Any] = {"sink": sink_name}
    if sink_name == "file":
        path = Path(e.get(ENV_PATH) or DEFAULT_PATH)
        writable = _file_is_appendable(path)
        status["writable"] = writable
        if not writable:
            logger.error(
                "audit log cannot be written at %s: tool calls will run, but none will be "
                "recorded. Set %s=stdout to ship audit lines with the container log, or "
                "point %s at a writable path such as a mounted volume.",
                path,
                ENV_SINK,
                ENV_PATH,
            )
    _SINK_STATUS = status
    return dict(status)


def sink_status() -> dict[str, Any] | None:
    """What :func:`check_configured_sink` found, or ``None`` if it has not run."""
    return None if _SINK_STATUS is None else dict(_SINK_STATUS)


def get_audit_log() -> AuditLog:
    """Return the process-wide audit log, building it on first call."""
    global _AUDIT_LOG
    if _AUDIT_LOG is None:
        _AUDIT_LOG = AuditLog(sink=_build_sink_from_env())
    return _AUDIT_LOG


def set_audit_log(audit_log: AuditLog | None) -> None:
    """Override (or clear) the singleton. Intended for tests."""
    global _AUDIT_LOG
    _AUDIT_LOG = audit_log


def is_unavailable() -> bool:
    """Whether the process-wide log cannot take a record now, without building it.

    See :attr:`AuditLog.unavailable`.
    """
    return _AUDIT_LOG is not None and _AUDIT_LOG.unavailable


def runtime_status() -> dict[str, Any]:
    """The process-wide log's :meth:`AuditLog.status`, without building it.

    ``/health`` calls this, and building the log constructs the sink, which
    for a file sink creates directories: on a hung mount that would hang the
    health check. A log nobody has used yet has nothing waiting.
    """
    if _AUDIT_LOG is None:
        return {"stalled": False, "backlog": 0, "backlog_bytes": 0, "dropped": 0}
    return _AUDIT_LOG.status()


async def drain_on_shutdown() -> None:
    """Write what is queued (:meth:`AuditLog.drain`). Server and replay shutdown.

    The sink is not closed: the process-wide log outlives one server
    lifespan, and a closed syslog handler would silently drop every record
    a later lifespan in the same process wrote.
    """
    if _AUDIT_LOG is not None:
        await _AUDIT_LOG.drain()


async def emit(
    controller: str,
    tool: str,
    args: dict[str, Any],
    result: Any,
    success: bool,
    latency_ms: float,
    error: str | None = None,
) -> AuditEvent:
    """Convenience wrapper around :meth:`AuditLog.emit` on the singleton."""
    return await get_audit_log().emit(
        controller=controller,
        tool=tool,
        args=args,
        result=result,
        success=success,
        latency_ms=latency_ms,
        error=error,
    )


# ---------------------------------------------------------------------------
# Helpers used by replay
# ---------------------------------------------------------------------------


def parse_jsonl(lines: Iterable[str]) -> list[AuditEvent]:
    """Parse audit JSONL into :class:`AuditEvent` objects.

    Empty lines are skipped. Lines that fail to parse raise ``ValueError``
    with the offending line number — better to fail loudly during replay
    than silently drop calls.
    """
    events: list[AuditEvent] = []
    for lineno, raw in enumerate(lines, start=1):
        text = raw.strip()
        if not text:
            continue
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {lineno}: not valid JSON ({exc})") from exc
        try:
            events.append(
                AuditEvent(
                    ts=payload["ts"],
                    controller=payload["controller"],
                    tool=payload["tool"],
                    args=payload.get("args", {}) or {},
                    result=payload.get("result"),
                    success=bool(payload.get("success", False)),
                    latency_ms=float(payload.get("latency_ms", 0.0)),
                    error=payload.get("error"),
                    schema=str(payload.get("schema", "1")),
                    client_id=payload.get("client_id"),
                    # Absent in logs written before v0.21.0; a missing field
                    # correctly reads as "this call was dispatched".
                    denied_by=payload.get("denied_by"),
                    # Absent from schema-1 logs, which predate correlation
                    # and the hash chain. Each reads as None.
                    event_id=payload.get("event_id"),
                    operation_id=payload.get("operation_id"),
                    # Absent before approvals were recorded; reads as None.
                    approved_by=payload.get("approved_by"),
                    chain_start=payload.get("chain_start"),
                    prev_hash=payload.get("prev_hash"),
                    hash=payload.get("hash"),
                )
            )
        except KeyError as exc:
            raise ValueError(f"line {lineno}: missing required field {exc}") from exc
    return events


__all__ = [
    "DEFAULT_PATH",
    "ENV_PATH",
    "ENV_SINK",
    "ENV_SYSLOG_ADDRESS",
    "MAX_BACKLOG",
    "MAX_BACKLOG_BYTES",
    "REDACTED",
    "SENSITIVE_KEY_PATTERNS",
    "VALID_SINKS",
    "WRITE_BOUND_SECONDS",
    "AuditDroppedError",
    "AuditEvent",
    "AuditLog",
    "AuditWriteTimeoutError",
    "FileSink",
    "OnWritten",
    "Sink",
    "StdoutSink",
    "SyslogSink",
    "check_configured_sink",
    "drain_on_shutdown",
    "emit",
    "get_audit_log",
    "is_unavailable",
    "parse_jsonl",
    "runtime_status",
    "scrub",
    "set_audit_log",
    "sink_status",
]


def __getattr__(name: str) -> Any:
    """Provide :data:`AUDIT_LOG` as a lazy module attribute."""
    if name == "AUDIT_LOG":
        return get_audit_log()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
