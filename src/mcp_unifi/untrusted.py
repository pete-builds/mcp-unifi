"""Neutralise controller-sourced text before it reaches the agent.

WHY
---
Every name and free-text field a tool returns came from the controller, and
the controller got it from whoever set it: a device or client name, a DHCP
hostname, an SSID, an alias or note, an alarm or event message. Anyone who
can name a device or join the Wi-Fi can put text in front of the agent
reading this server's output. Four shapes of that text deceive a model or
the person reading over its shoulder:

* **Bidi controls** (U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F,
  U+061C) make text display in a different order from the one it is stored
  in, so what the operator sees is not what the agent reads.
* **Invisible format characters**: zero-width spaces and joiners, the word
  joiner, the byte-order mark, and the Unicode tag block (U+E0000 to
  U+E007F), which mirrors ASCII invisibly ("ASCII smuggling": a model reads
  an instruction no human sees). Runs of variation selectors carry hidden
  bytes the same way.
* **Control characters**: a newline in a hostname is how injected text
  pretends to be a new line of the conversation; NUL, ESC and the C1 range
  fake structure or terminal behaviour.
* **Huge strings**: one 100 KB name buries the rest of the response.

WHAT HAPPENS TO A STRING
------------------------
:func:`neutralize_untrusted_text` walks a tool response after redaction and
rewrites every string value and every string dict key:

1. Each maximal run of removed code points becomes one U+FFFD
   (REPLACEMENT CHARACTER). Removed: every Unicode format character
   (category ``Cf``: all the bidi controls, zero-width characters, the BOM,
   the soft hyphen, the tag block), every control character that is not
   whitespace (C0, DEL, C1), lone surrogates, and a variation selector that
   follows another variation selector. A replacement rather than silent
   deletion, so that ``"Gateway\\u200b"`` reads ``"Gateway\\ufffd"`` and not
   as a perfect copy of the real ``"Gateway"``, and so that a string made only
   of invisible characters is never emptied (an error envelope with an empty
   ``error`` would stop reading as an error).
2. Each whitespace control character (tab, newline, carriage return,
   vertical tab, form feed, the four information separators, NEL, and the
   line and paragraph separators) becomes one plain space. No controller name
   needs a line break, and a space keeps the words of a multi-line message
   apart.
3. Kept on purpose: U+200D (ZERO WIDTH JOINER) when the characters on both
   sides of it are emoji, because family, flag and profession emoji are
   built from it; one variation selector after a base character (VS16 makes
   an emoji, VS17 and above select CJK glyph variants, the latter only after
   a CJK ideograph); and the three Unicode-recommended subdivision flags
   (England, Scotland, Wales), which are written with tag characters. Every
   other ZWJ and every other tag character is removed. Letters of every
   script, accents and combining marks, CJK, Arabic, Hebrew and emoji are
   never touched.
4. A string received longer than :data:`MAX_TEXT_CHARS` characters is cut
   so that it ends with a marker stating the original length, and the whole
   result, marker included, is at most :data:`MAX_TEXT_CHARS` long. Only the
   kept head is examined, so the cost per string is bounded by the cap
   whatever the input length.

The walk is deterministic and idempotent: running it twice gives the same
result as running it once, because nothing it writes is something it
removes, and a truncated string is already within the cap.

WHAT IS NOT TOUCHED
-------------------
* :class:`Verbatim` strings: server-built values the caller must receive
  exactly, such as the base64 image body of a Protect snapshot. Wrapping is an
  explicit act at the one place the value is built.
* The preview ``token`` in ``format_preview_envelope``, restored after the walk
  the same way it is restored after redaction.
* ``backup_config``'s envelope, which is input to ``restore_config``. Restore
  matches records by name, so a backup whose names were rewritten would plan a
  delete of the live record and a create of the rewritten one, and would write
  a cut value back as the real one. It is serialised by
  ``format_round_trip_json`` instead, redacted but never rewritten, and its
  text stays ASCII-escaped JSON, so no invisible character renders raw in the
  text block. See ADR 0013.

OBSERVABILITY
-------------
When a response is altered, one WARNING is logged per tool call, naming the
tool and the counts. Never the text: the text is the attack.
:class:`UntrustedTextLogMiddleware` holds the per-call tally so a tool that
serialises more than once still logs once.
"""

from __future__ import annotations

import logging
import unicodedata
from contextvars import ContextVar
from dataclasses import dataclass, fields
from typing import Any

from fastmcp.server.middleware.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp import types as mt

logger = logging.getLogger("mcp_unifi.untrusted")

#: Longest string a tool response carries, in characters (code points),
#: truncation marker included. Real names are tens of characters; an alarm
#: message or a controller error body is a few hundred. 4096 keeps every
#: legitimate value whole (a PEM certificate is under 3,000) while capping a
#: hostile one at about 1/25th of a 100 KB name.
MAX_TEXT_CHARS = 4096
#: Longer than any `` [n]`` a key collision can append.
_SUFFIX_ROOM = 16

#: What a run of removed characters becomes.
REPLACEMENT = "\ufffd"

#: Appended to a cut string. ``{length}`` is the original length in characters.
TRUNCATION_MARKER = "\u2026[truncated from {length} characters]"

_ZWJ = "\u200d"

#: The Unicode-recommended (RGI) subdivision flags: a black flag, a region
#: code spelled in tag characters, and CANCEL TAG. The only tag-character
#: sequences kept. Any other tag character is the ASCII-smuggling carrier.
_RGI_TAG_FLAGS: tuple[str, ...] = tuple(
    "\U0001f3f4" + "".join(chr(0xE0000 + ord(c)) for c in code) + "\U000e007f"
    for code in ("gbeng", "gbsct", "gbwls")
)

#: Single emoji-ish code points outside the ranges in :func:`_is_emoji`.
_EMOJI_SINGLES: frozenset[int] = frozenset(
    {
        0x00A9,
        0x00AE,
        0x203C,
        0x2049,
        0x20E3,
        0x2122,
        0x2139,
        0x2934,
        0x2935,
        0x3030,
        0x303D,
        0x3297,
        0x3299,
        0xFE0F,
    }
)


class Verbatim(str):
    """A server-built string the sanitiser passes through unchanged.

    For values the caller must get back exactly and that no controller text
    can reach, such as a base64 body whose alphabet holds no character this
    module removes and whose size another check already bounds. Wrap at the
    one place the value is built, with a comment saying why.
    """

    __slots__ = ()


@dataclass
class TextChanges:
    """Counts of what :func:`neutralize_untrusted_text` changed. Never content."""

    strings_changed: int = 0
    characters_replaced: int = 0
    line_breaks_replaced: int = 0
    strings_truncated: int = 0
    keys_changed: int = 0

    def __bool__(self) -> bool:
        return any(getattr(self, f.name) for f in fields(self))

    def add(self, other: TextChanges) -> None:
        for f in fields(self):
            setattr(self, f.name, getattr(self, f.name) + getattr(other, f.name))


#: The tally for the tool call in progress, set by
#: :class:`UntrustedTextLogMiddleware`. ``None`` outside a tool call.
_CALL_CHANGES: ContextVar[TextChanges | None] = ContextVar(
    "mcp_unifi_untrusted_changes", default=None
)


def _is_emoji(ch: str) -> bool:
    """Rough emoji test, used only to decide whether a ZWJ is joining emoji."""
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or 0x2190 <= cp <= 0x21FF
        or 0x25A0 <= cp <= 0x25FF
        or cp in _EMOJI_SINGLES
    )


def _is_variation_selector(ch: str) -> bool:
    cp = ord(ch)
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def _is_cjk_ideograph(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x3400 <= cp <= 0x4DBF
        or 0x4E00 <= cp <= 0x9FFF
        or 0xF900 <= cp <= 0xFAFF
        or 0x20000 <= cp <= 0x3FFFF
    )


def _removed(text: str, i: int, kept_before: str) -> bool:
    """True when ``text[i]`` is removed (part of a run that becomes U+FFFD).

    ``kept_before`` is the last character already written to the output. A
    ZWJ is judged by it rather than by ``text[i - 1]``: when the character
    before the joiner was itself removed (a second VS16, say), the joiner
    would otherwise survive next to a U+FFFD and be removed on a second pass,
    and the walk would not be idempotent. The emoji after a joiner is never
    removed, so the right-hand side can be read from the input.
    """
    ch = text[i]
    prev = text[i - 1] if i > 0 else ""
    if ch == _ZWJ:
        nxt = text[i + 1] if i + 1 < len(text) else ""
        return not (kept_before and nxt and _is_emoji(kept_before) and _is_emoji(nxt))
    if _is_variation_selector(ch):
        if prev and _is_variation_selector(prev):
            return True
        return ord(ch) >= 0xE0100 and not (prev and _is_cjk_ideograph(prev))
    category = unicodedata.category(ch)
    return category in ("Cf", "Cs") or (category == "Cc" and not ch.isspace())


def _clean(text: str, changes: TextChanges) -> str:
    """Replace removed runs and line breaks; no length cap."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_run = False
    while i < n:
        ch = text[i]
        if ch == "\U0001f3f4":
            flag = next((f for f in _RGI_TAG_FLAGS if text.startswith(f, i)), None)
            if flag is not None:
                out.append(flag)
                i += len(flag)
                in_run = False
                continue
        if _removed(text, i, out[-1][-1] if out else ""):
            changes.characters_replaced += 1
            if not in_run:
                out.append(REPLACEMENT)
                in_run = True
        elif ch.isspace() and unicodedata.category(ch) in ("Cc", "Zl", "Zp"):
            # Tab, newline and the other whitespace controls, NEL, LINE and
            # PARAGRAPH SEPARATOR. Ordinary spaces (category Zs, such as the
            # no-break space) are left alone: they display as a space.
            changes.line_breaks_replaced += 1
            out.append(" ")
            in_run = False
        else:
            out.append(ch)
            in_run = False
        i += 1
    return "".join(out)


def neutralize_text(text: str, changes: TextChanges | None = None) -> str:
    """Return ``text`` with hostile characters replaced and its length capped.

    See the module docstring for the rules. ``changes``, when given, is
    incremented with what was altered. :class:`Verbatim` input is returned as is.
    """
    if isinstance(text, Verbatim):
        return text
    if len(text) <= MAX_TEXT_CHARS and text.isascii() and text.isprintable():
        # Fast path for ids, MACs, IPs and most names: printable ASCII holds
        # nothing this module removes.
        return text
    local = TextChanges()
    if len(text) > MAX_TEXT_CHARS:
        # The cap is on the string as received, so the work is bounded by the
        # cap, not by the input: a 10 MB name is sliced, never walked. Only
        # the kept head is cleaned (with no context beyond the cut, so a ZWJ
        # or variation selector left at the end is judged as the last
        # character it now is), and the counts cover that head. The marker
        # states the original length.
        marker = TRUNCATION_MARKER.format(length=len(text))
        head = text[: MAX_TEXT_CHARS - len(marker)]
        if not (head.isascii() and head.isprintable()):
            head = _clean(head, local)
        cleaned = head + marker
        local.strings_truncated += 1
    else:
        cleaned = _clean(text, local)
    if cleaned != text:
        local.strings_changed += 1
    if changes is not None:
        changes.add(local)
    return cleaned


def lookalike_key(name: str) -> str:
    """The form two names share when they read the same after neutralising.

    Neutralised, trimmed and case-folded. Name lookups that take a name from
    the agent compare this on both sides, so a name the agent read back
    (``"Internet 1 "`` from a record really named ``"Internet 1\\n"``) finds
    every record that displays that way, and the lookup refuses when there
    is more than one, instead of silently picking the record whose raw name
    happens to equal the input.
    """
    return neutralize_text(name).strip().casefold()


def _walk(value: Any, changes: TextChanges) -> Any:
    if isinstance(value, Verbatim):
        return value
    if isinstance(value, str):
        return neutralize_text(value, changes)
    if isinstance(value, dict):
        return _walk_dict(value, changes)
    if isinstance(value, list):
        return [_walk(item, changes) for item in value]
    if isinstance(value, tuple):
        return tuple(_walk(item, changes) for item in value)
    return value


def _walk_dict(value: dict[Any, Any], changes: TextChanges) -> dict[Any, Any]:
    """Rebuild a dict with neutralised keys and values, losing no entry.

    Keys that are already clean keep their names, whatever their position: a
    hostile key that cleans to the text of a real key never takes the real
    key's name. A cleaned key that collides with a kept key or an earlier
    cleaned key gets `` [2]``, `` [3]`` and so on, with its text shortened so
    the result stays within :data:`MAX_TEXT_CHARS`. Every key the walk writes
    is clean and unique, so a second walk changes nothing.
    """
    cleaned: list[tuple[Any, Any, bool]] = []
    for key, item in value.items():
        if isinstance(key, str) and not isinstance(key, Verbatim):
            new_key = neutralize_text(key, changes)
            cleaned.append((new_key, item, new_key != key))
        else:
            cleaned.append((key, item, False))
    taken = {key for key, _, changed in cleaned if not changed}
    out: dict[Any, Any] = {}
    # Where the search for a free suffix resumes, so many keys that clean to
    # one name cost linear work. Keys alike up to the longest suffix share it.
    next_suffix: dict[str, int] = {}
    for key, item, changed in cleaned:
        if changed:
            changes.keys_changed += 1
            if key in taken:
                stem = key[: MAX_TEXT_CHARS - _SUFFIX_ROOM]
                key, used = _suffixed(key, taken, next_suffix.get(stem, 2))
                next_suffix[stem] = used + 1
            taken.add(key)
        out[key] = _walk(item, changes)
    return out


def _suffixed(key: str, taken: set[Any], start: int) -> tuple[str, int]:
    """``key`` plus the first free `` [n]`` from ``start``, within the cap and clean."""
    n = start
    while True:
        suffix = f" [{n}]"
        # Clean the shortened head on its own: a ZWJ or selector left at the
        # cut must go now, or a second walk would remove it and rename the key.
        head = _clean(key[: MAX_TEXT_CHARS - len(suffix)], TextChanges())
        candidate = head + suffix
        if candidate not in taken:
            return candidate, n
        n += 1


def neutralize_untrusted_text(data: object) -> Any:
    """Return a copy of ``data`` with every string neutralised. Logs counts.

    The one function every tool-response serialiser calls after
    :func:`~mcp_unifi.redaction.redact`. Strings and string dict keys are
    rewritten by :func:`neutralize_text`; other scalars pass through; dicts,
    lists and tuples are rebuilt, so the input is never mutated.

    When anything changed, the counts go to the tally of the tool call in
    progress (logged once by :class:`UntrustedTextLogMiddleware`), or straight
    to one WARNING when there is no tool call.
    """
    changes = TextChanges()
    cleaned = _walk(data, changes)
    if changes:
        tally = _CALL_CHANGES.get()
        if tally is not None:
            tally.add(changes)
        else:
            _log_changes("(no tool call)", changes)
    return cleaned


def _log_changes(tool: str, changes: TextChanges) -> None:
    logger.warning(
        "untrusted text altered in %s output: %d string(s) changed, %d character(s) "
        "replaced, %d line break(s) replaced by spaces, %d string(s) truncated, "
        "%d key(s) changed",
        tool,
        changes.strings_changed,
        changes.characters_replaced,
        changes.line_breaks_replaced,
        changes.strings_truncated,
        changes.keys_changed,
        extra={"tool": tool, "untrusted_text": vars(changes).copy()},
    )


class UntrustedTextLogMiddleware(Middleware):
    """Log one WARNING per tool call whose output had text neutralised.

    Holds a fresh :class:`TextChanges` for the call in a context variable;
    :func:`neutralize_untrusted_text` adds to it, however many times the tool
    serialises. Logs the tool name and counts only. Changes nothing in the
    result.
    """

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        changes = TextChanges()
        reset = _CALL_CHANGES.set(changes)
        try:
            return await call_next(context)
        finally:
            _CALL_CHANGES.reset(reset)
            if changes:
                _log_changes(str(context.message.name), changes)


__all__ = [
    "MAX_TEXT_CHARS",
    "REPLACEMENT",
    "TRUNCATION_MARKER",
    "TextChanges",
    "UntrustedTextLogMiddleware",
    "Verbatim",
    "lookalike_key",
    "neutralize_text",
    "neutralize_untrusted_text",
]
