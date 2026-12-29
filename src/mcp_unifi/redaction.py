"""Canonical secret-redaction rules, shared by every path that emits data.

Why this module exists
----------------------
Redaction used to live inside :mod:`mcp_unifi.audit` and
:mod:`mcp_unifi.logging_setup`, which meant it covered exactly two paths:
the audit log and log records. The **read path was never covered**. So
``list_wlans`` returned every SSID's ``x_passphrase`` in cleartext to the
caller, and ``list_dynamic_dns`` returned provider ``x_password`` values —
while ``update_wlan``'s docstring promised "passphrases are redacted in the
response" and ``list_dynamic_dns``'s promised the password "comes back
redacted". Both promises were false, in a public repository.

The underlying defect was structural: redaction was treated as a *logging*
concern rather than an *output* concern. This module is the single source of
truth for both, so a fix in one place covers every emitter.

Threat model note: the caller here is an LLM, and tool output frequently ends
up in transcripts, logs, and context windows that outlive the request. A WPA
pre-shared key that reaches any of those is disclosed. There is no read path
that legitimately needs a cleartext secret.

Coverage, and where it is enforced
----------------------------------
This module supplies the rule. For a long time it could not enforce it:
nothing intercepted a tool response, so a read path was covered only when its
module called :func:`redact` on the way out. The first pass wired exactly two
modules (``wlans`` and ``dynamic_dns``) while this docstring already spoke as
though reads were redacted by default, so ``list_networks``,
``get_network_details``, ``backup_config``, and the Access credential reads
kept handing back raw controller records — WireGuard ``x_private_key``,
site-to-site ``x_ipsec_pre_shared_key``, and RADIUS ``x_secret`` among them.
Credit to Adrian Birzu (@adibirzu) for finding that gap. Two more rounds of
per-tool wiring followed, and a stub-mode sweep still found 24 Network tools
returning records unredacted.

The rule is now applied in one place: ``modules.network._common.format_json``,
the serialiser every module's tools return through, calls :func:`redact` on
every response. A new tool is covered before its author thinks about it, and a
record type that grows a secret field on a newer firmware (issue #124's
OpenVPN keys) is covered the day it appears. The single deliberate exception
is the preview-then-confirm ``token``, restored after redaction by
``_pending.format_preview_envelope`` because the caller must hand it back.
``tests/test_output_redaction.py`` sweeps every callable tool and fails on the
first leak. The per-tool :func:`redact` calls that already exist stay: the
walk is idempotent and they document which records are known to carry
secrets.

Two failure modes, not one
--------------------------
The wiring gap above is the visible one. The second is quieter and worse: a
tool can call :func:`redact` on a record whose secret field matches no pattern,
and the call is a no-op that *reads* as coverage. Device records were exactly
that — ``x_authkey`` and ``x_vwirekey`` are credentials that ``psk``,
``secret``, ``token`` and the rest all miss, so wrapping ``list_devices``
alone would have changed nothing while looking fixed in the diff. The same
held for the Access visitor ``pass_code``.

So a redaction change is only finished when both halves are checked: the read
path calls :func:`redact`, **and** ``SENSITIVE_KEY_PATTERNS`` actually matches
the field. The test for a new redaction must fail before the change for the
right reason — if it would have passed with the pattern alone, or with the
wiring alone, it is not testing what it claims to.

Write paths count as emitters
-----------------------------
A ``dry_run`` preview echoes the payload the caller supplied, and a create
returns the record the controller echoes back. Both carry the passphrase the
caller just typed straight into the transcript, which is where it outlives the
request. ``wlans`` redacts both; the ``composites`` module now does the same,
including the ``partial`` record surfaced when a composite rolls back.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote

#: Substrings (case-insensitive) that mark a dict key as sensitive. A key
#: matches if any pattern is a substring of the lowercased key. This catches
#: ``api_key``, ``X-API-Key``, ``unifi_api_key``, ``passphrase``,
#: ``x_passphrase``, ``password``, ``x_password``, ``Password``,
#: ``auth_token``, ``Bearer``-style ``token`` keys, ``client_secret``,
#: RADIUS/PSK material (``x_secret``, ``wpa_psk``, ``radius_secret``), the
#: site-to-site IPsec key (``x_ipsec_pre_shared_key``) and the WireGuard peer
#: key (``x_preshared_key``) alongside ``x_private_key``, the device
#: management and mesh keys (``x_authkey``, ``x_inform_authkey``,
#: ``x_vwirekey``), the ``passwd`` spelling of a stored password, the
#: Access visitor pass code in both its spellings, the Access PIN and NFC
#: card number (``pin_code``, ``card_id``, ``nfc_id``), the Protect RTSP
#: alias and stream URL (``rtspAlias``, ``rtspUrl``), and the five OpenVPN key
#: fields a ``remote-user-vpn`` network record carries (``x_ca_key``,
#: ``x_server_key``, ``x_dh_key``, ``x_shared_client_key``, ``x_auth_key``).
#:
#: The OpenVPN spellings were reported from a live two-controller UniFi OS
#: 5.1 deployment (issue #124): ``list_networks`` handed back the complete
#: OpenVPN PKI, CA private key included, because none of the five contains
#: ``private_key``, ``privkey``, ``psk`` or any other listed substring. Note
#: ``x_auth_key`` with an underscore is a different spelling from the device
#: ``x_authkey`` and matches neither ``authkey`` nor the rejected ``auth``.
#: The certificate fields beside them (``x_ca_crt``, ``x_server_crt``) are
#: public material and stay visible.
#:
#: Substring matching is the whole mechanism, and it cuts both ways. ``psk``
#: catches ``wpa_psk`` but does **not** catch ``x_ipsec_pre_shared_key`` or
#: ``x_preshared_key``, because neither contains the literal three letters —
#: hence the two explicit spellings below. ``password`` likewise does not
#: catch ``passwd``, and ``pass_code`` does not catch ``passcode``. Every
#: spelling a controller actually uses has to be written out. ``api_key``
#: likewise does not catch the ``X-API-Key`` header spelling — this docstring
#: claimed it did, and was wrong for as long as it has existed — so
#: ``api-key`` is listed alongside it.
#:
#: In the other direction, patterns that would swallow references are
#: deliberately absent, and each one below was a real candidate rejected
#: against a real near-miss in this codebase:
#:
#: * ``radius`` → would redact ``radiusprofile_id`` and RADIUS profile names.
#: * ``key`` or ``_key`` → would redact ``setting_key`` (the settings-section
#:   name echoed by every ``set_*`` preview), ``keys_added``/``keys_lost`` in
#:   the guest-portal diff, and the WireGuard ``public_key``, which is not a
#:   secret and is exactly what a caller needs to configure a peer.
#: * ``auth`` → would redact the guest-portal ``auth`` mode (``"none"``,
#:   ``"hotspot"``) and ``auth_required``. Hence ``authkey``, not ``auth``.
#: * ``pin`` → would redact ``pin_length`` on an Access credential, and
#:   substring-matches straight through ``mapping``.
#: * ``code`` → would redact ``status_code``, ``country_code``, and every
#:   other ``*_code`` field. Hence the two exact pass-code spellings.
#:
#: Add a pattern only when it names a value, never a reference.
SENSITIVE_KEY_PATTERNS: frozenset[str] = frozenset(
    {
        "passphrase",
        "x_passphrase",
        "api_key",
        "api-key",
        "password",
        "passwd",
        "secret",
        "token",
        "psk",
        "pre_shared_key",
        "preshared_key",
        "privkey",
        "private_key",
        "authkey",
        "vwirekey",
        "pass_code",
        "passcode",
        "x_ca_key",
        "x_server_key",
        "x_dh_key",
        "x_shared_client_key",
        "x_auth_key",
        "x_iapp_key",
        # VPN client networks keep the provider's whole config file as one
        # string, and that file holds the private key.
        "openvpn_configuration",
        "wireguard_client_configuration_file",
        "x_wep",
        # The key a device encrypts its remote syslog with.
        "syslog_key",
        # Guest-portal payment gateways whose credential matches nothing above.
        "x_quickpay_apikey",
        "x_merchantwarrior_apikey",
        "x_authorize_transactionkey",
        "x_paypal_signature",
        # The whole-backup argument restore_config takes. backup_config strips
        # secrets before it emits an envelope, but the argument is whatever
        # the caller pasted, and the audit log would otherwise keep it whole.
        "backup_json",
        # Access credential material: a PIN is the credential itself, and an
        # NFC card number is what a cloner needs. No tool takes either back
        # as an argument; credentials are addressed by their ``id``. The PIN
        # record's ``pin_length`` matches none of these and stays visible.
        "pin_code",
        "card_id",
        "nfc_id",
        # Protect stream handles. An RTSP alias is the bearer secret in the
        # stream URL (anyone holding it can watch the camera), and the URL
        # embeds it. No tool here serves live RTSP or takes either back.
        # ``isRtspEnabled`` is a flag and matches neither spelling.
        "rtspalias",
        "rtspurl",
        # The public link to a shared camera stream: the link is the secret.
        "sharelink",
    }
)

#: Keys that contain a pattern above but name a flag or a reference, never a
#: value. Checked before the patterns, by exact lowercased match, so the list
#: cannot widen by accident the way a pattern can. Each entry is a real
#: collision the serialiser-level sweep hit, and each is pinned in
#: ``tests/test_redaction.py``:
#:
#: * ``secrets_stripped`` → the ``backup_config`` envelope's boolean saying
#:   whether any secret was stripped. ``secret`` matched it, so the flag
#:   itself came out as ``[REDACTED]`` and ``restore_config`` could not read
#:   it back as a bool.
#: * ``api_key_file``, ``access_api_key_file``, ``os_password_file``,
#:   ``auth_token_file`` → the *path* a file-backed secret is read from,
#:   reported by ``Settings.safe_repr()`` at startup so an operator can see
#:   which mount was loaded. ``api_key``, ``password`` and ``token`` matched
#:   them, so the startup line showed ``[REDACTED]`` where the path belonged.
#:   The contents never enter any record; ``tests/test_secret_files.py``
#:   proves that from a captured boot.
#: * ``private_preshared_keys_enabled`` → the wlanconf boolean saying whether
#:   per-client PSKs are on. ``preshared_key`` matched it, so the flag came
#:   out as ``[REDACTED]``. The key list itself (``private_preshared_keys``)
#:   still matches and stays hidden.
#: * ``openvpn_configuration_filename``,
#:   ``wireguard_client_configuration_filename`` → the name of the uploaded
#:   VPN client file. The file's contents match and stay hidden.
NON_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "secrets_stripped",
        "api_key_file",
        "access_api_key_file",
        "os_password_file",
        "auth_token_file",
        "private_preshared_keys_enabled",
        "openvpn_configuration_filename",
        "wireguard_client_configuration_filename",
        # The ``x_`` fields known to hold no secret: see SECRET_KEY_PREFIX.
        "x_aes_gcm",
        "x_ca_crt",
        "x_fingerprint",
        "x_has_ssh_hostkey",
        "x_ipsec_esp_dh_group",
        "x_server_crt",
        "x_ssh_hostkey_fingerprint",
    }
)

#: The controller starts the name of a secret field with ``x_``. A field that
#: does is hidden even if no pattern lists it, unless ``NON_SECRET_KEYS`` does.
#: Several leaks came from a field nobody had listed yet; with this rule a new one
#: is hidden until somebody decides it is safe, not shown until somebody notices.
SECRET_KEY_PREFIX = "x_"  # noqa: S105 - a field name prefix, not a secret

#: Fields a person types prose into. Their text is shown as it is: a backup is
#: restored by comparing and rewriting them, so a marker here would replace it.
FREE_TEXT_KEYS: frozenset[str] = frozenset({"name", "note", "description"})

#: Text that holds a private or pre-shared key, in any field but the free-text
#: ones: a PEM or OpenVPN key block, or a key line of a WireGuard config file.
_KEY_TEXT = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|OPENVPN [A-Z0-9 -]*KEY)"
    r"|(?:^|\\n|[\r\n])[ \t]*(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*[A-Za-z0-9+/]",
    re.IGNORECASE,
)

#: Sentinel written in place of a redacted value on **output** paths.
#: Deliberately human-readable: a caller seeing this should understand the
#: value was withheld on purpose, not that the field is empty or unset.
REDACTED_OUTPUT = "[REDACTED]"

#: Sentinel used on the audit-log path. Kept distinct for backward
#: compatibility with existing audit records and their tests.
REDACTED = "***"


#: What ``backup_config`` writes in place of a secret.
REDACTED_ON_BACKUP = "<redacted-on-backup>"

#: Every marker this server writes where a secret was. Compared whole, never
#: searched for inside a value: a real secret may contain one.
REDACTION_MARKERS: frozenset[str] = frozenset({REDACTED_OUTPUT, REDACTED, REDACTED_ON_BACKUP})
_FOLDED_MARKERS = frozenset(marker.casefold() for marker in REDACTION_MARKERS)

#: Keys whose value names a host but can be a whole URL with a secret in it:
#: ``server`` on a Dynamic DNS record is the custom update URL.
URL_KEYS: frozenset[str] = frozenset({"server"})

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
#: An optional scheme, a dotted host name or IPv4 address, an optional port,
#: then nothing or a path, query or fragment. Anything else is not shown.
_HOST_THEN_REST = re.compile(
    rf"((?:https?://)?(?:{_OCTET}(?:\.{_OCTET}){{3}}|(?:{_LABEL}\.)+[A-Za-z]{{2,63}})(?::[0-9]{{1,5}})?)"
    r"([/?#].*)?",
    re.DOTALL,
)


def mask_url(url: str, sentinel: str) -> str:
    """Show only the host of ``url``, and ``sentinel`` for whatever follows it.

    Fails closed. A secret can sit in the login, the path, the query or the
    fragment, in more spellings than a rule per place can name, so nothing but
    the host (with its scheme and port) is ever shown. A value holding an
    ``@``, or one that does not start with a well-formed host, is hidden whole.
    """
    match = _HOST_THEN_REST.fullmatch(url)
    if not url or (match and "@" not in url and match[2] is None):
        return url
    if match is None or "@" in url:
        return sentinel
    return f"{match[1]}/{sentinel}"


def url_secrets(url: str) -> list[str]:
    """What :func:`mask_url` hides in ``url``, whole and in pieces.

    For masking an error message in which the controller echoes one of them.
    """
    if mask_url(url, REDACTED) == url:
        return []
    match = _HOST_THEN_REST.fullmatch(url)
    hidden = match[2] if match and "@" not in url else url
    pieces = [hidden, hidden[1:], *re.split(r"[/?#&;=@:]+", hidden)]
    return [url, *pieces, *(unquote(piece) for piece in pieces)]


def is_marker(value: str) -> bool:
    """True for a marker, also with other letter case, outer spaces or percent-encoding."""
    return unquote(value).strip().casefold() in _FOLDED_MARKERS


def _is_masked_url(value: str) -> bool:
    """True when ``value`` is what :func:`mask_url` writes for some URL."""
    host, slash, marker = value.strip().rpartition("/")
    if not is_marker(marker):
        return False
    return not slash or mask_url(host, REDACTED) == host


def _holds_marker(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any(_holds_marker(item) for item in value.values())
    if isinstance(value, list | tuple):
        return any(_holds_marker(item) for item in value)
    return isinstance(value, str) and is_marker(value)


def _is_hidden_text(value: Any) -> bool:
    """True for a marker, or a list with one in it, under a name that is not secret."""
    if isinstance(value, list | tuple):
        return any(_is_hidden_text(item) for item in value)
    return isinstance(value, str) and value in (REDACTED_OUTPUT, REDACTED_ON_BACKUP)


def masked_fields(values: Any) -> list[str]:
    """The hidden fields in ``values``, at any depth, that hold a marker.

    A caller reads a record with its secrets masked. Sent back in a write, the
    marker would replace the real secret on the controller. Field names are
    compared without case.
    """
    if isinstance(values, list | tuple):
        return [name for item in values for name in masked_fields(item)]
    if not isinstance(values, Mapping):
        return []
    found: list[str] = []
    for key, value in values.items():
        name = str(key)
        if is_sensitive(name):
            if _holds_marker(value):
                found.append(name)
        elif name.lower() in URL_KEYS and isinstance(value, str):
            if _is_masked_url(value):
                found.append(name)
        elif name.lower() not in FREE_TEXT_KEYS and _is_hidden_text(value):
            # Hidden for its text, not its name. ``***`` could be a real value here.
            found.append(name)
        else:
            found.extend(masked_fields(value))
    return found


def marker_refusal(values: Any) -> str | None:
    """Why a write of ``values`` must be refused, or ``None`` when it holds no marker."""
    fields = masked_fields(values)
    if not fields:
        return None
    return (
        f"{', '.join(fields)} holds a redaction marker, not the real value, so nothing was "
        "written. Send the real value, or leave the field out of an update to keep what "
        "the controller has."
    )


def is_sensitive(key: str) -> bool:
    """True when ``key`` names a field whose value must never be emitted."""
    lowered = key.lower()
    if lowered in NON_SECRET_KEYS:
        return False
    return lowered.startswith(SECRET_KEY_PREFIX) or any(
        pattern in lowered for pattern in SENSITIVE_KEY_PATTERNS
    )


def _walk_item(key: str, value: Any, sentinel: str) -> Any:
    if is_sensitive(key):
        return sentinel
    if key.lower() in FREE_TEXT_KEYS and isinstance(value, str):
        return value
    if key.lower() in URL_KEYS:
        if isinstance(value, str):
            return mask_url(value, sentinel)
        if isinstance(value, list | tuple):
            return [_walk_item(key, item, sentinel) for item in value]
    return _walk(value, sentinel)


def _walk(value: Any, sentinel: str) -> Any:
    if isinstance(value, dict):
        return {k: _walk_item(str(k), v, sentinel) for k, v in value.items()}
    if isinstance(value, list):
        return [_walk(item, sentinel) for item in value]
    if isinstance(value, tuple):
        return tuple(_walk(item, sentinel) for item in value)
    if isinstance(value, str) and _KEY_TEXT.search(value):
        return sentinel
    return value


def redact(value: Any, sentinel: str = REDACTED_OUTPUT) -> Any:
    """Recursively redact sensitive values for **output to a caller**.

    Dict values whose key :func:`is_sensitive` are replaced with ``sentinel``,
    and so is text that holds a private key. Lists and tuples are walked
    element-wise; other scalars pass through. The returned structure is always
    a fresh object, so callers may mutate it without affecting their input.

    Use this on every tool response that carries controller records. It is
    cheap (a dict walk over a payload already destined for ``json.dumps``) and
    it is the only thing standing between a WPA key and a transcript.
    """
    return _walk(value, sentinel)


def scrub(value: Any) -> Any:
    """Recursively redact sensitive values for the **audit log**.

    Identical traversal to :func:`redact`, but writes the ``"***"`` sentinel
    the audit records have always used.
    """
    return _walk(value, REDACTED)


__all__ = [
    "FREE_TEXT_KEYS",
    "NON_SECRET_KEYS",
    "REDACTED",
    "REDACTED_ON_BACKUP",
    "REDACTED_OUTPUT",
    "REDACTION_MARKERS",
    "SECRET_KEY_PREFIX",
    "SENSITIVE_KEY_PATTERNS",
    "URL_KEYS",
    "is_marker",
    "is_sensitive",
    "marker_refusal",
    "mask_url",
    "masked_fields",
    "redact",
    "scrub",
    "url_secrets",
]
