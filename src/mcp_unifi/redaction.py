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
    }
)

#: Sentinel written in place of a redacted value on **output** paths.
#: Deliberately human-readable: a caller seeing this should understand the
#: value was withheld on purpose, not that the field is empty or unset.
REDACTED_OUTPUT = "[REDACTED]"

#: Sentinel used on the audit-log path. Kept distinct for backward
#: compatibility with existing audit records and their tests.
REDACTED = "***"


#: Keys whose value is a URL that must stay readable but can carry a secret:
#: ``server`` on a Dynamic DNS record is the custom update URL, and providers
#: put their token in its query string.
URL_KEYS: frozenset[str] = frozenset({"server"})

#: The controller's own fill-ins in an update URL (``%h`` host name, ``%i`` IP).
_URL_PLACEHOLDER = re.compile(r"(?:%[a-zA-Z])+")
_URL_LOGIN = re.compile(r"(?<=//)[^/?#]*(?=@)|^[^/?#]*(?=@)")


def mask_url(url: str, sentinel: str) -> tuple[str, list[str]]:
    """Mask the login and every query value in ``url``; also return what was hidden.

    The host, the path, the parameter names and the ``%h`` / ``%i``
    placeholders stay. A parameter with no ``=`` is masked whole, because some
    providers send the token that way.
    """
    hidden: list[str] = []

    def hide(value: str) -> str:
        if not value or _URL_PLACEHOLDER.fullmatch(value):
            return value
        hidden.append(value)
        return sentinel

    base, mark, query = url.partition("?")
    base = _URL_LOGIN.sub(lambda match: hide(match[0]), base, count=1)
    parts = re.split(r"([&;])", query)
    for index in range(0, len(parts), 2):
        name, equals, value = parts[index].partition("=")
        parts[index] = f"{name}={hide(value)}" if equals else hide(name)
    return base + mark + "".join(parts), hidden


def is_masked_url(value: object) -> bool:
    """True when ``value`` is a URL as :func:`mask_url` returned it to someone.

    Writing it back would replace the real token with the marker. Any marker
    counts, percent-encoded or not.
    """
    if not isinstance(value, str):
        return False
    text = unquote(value)
    return REDACTED in text or "redacted" in text.lower()


def is_sensitive(key: str) -> bool:
    """True when ``key`` names a field whose value must never be emitted."""
    lowered = key.lower()
    if lowered in NON_SECRET_KEYS:
        return False
    return any(pattern in lowered for pattern in SENSITIVE_KEY_PATTERNS)


def _walk_item(key: str, value: Any, sentinel: str) -> Any:
    if is_sensitive(key):
        return sentinel
    if isinstance(value, str) and key.lower() in URL_KEYS:
        return mask_url(value, sentinel)[0]
    return _walk(value, sentinel)


def _walk(value: Any, sentinel: str) -> Any:
    if isinstance(value, dict):
        return {k: _walk_item(str(k), v, sentinel) for k, v in value.items()}
    if isinstance(value, list):
        return [_walk(item, sentinel) for item in value]
    if isinstance(value, tuple):
        return tuple(_walk(item, sentinel) for item in value)
    return value


def redact(value: Any, sentinel: str = REDACTED_OUTPUT) -> Any:
    """Recursively redact sensitive values for **output to a caller**.

    Dict values whose key matches :data:`SENSITIVE_KEY_PATTERNS` are replaced
    with ``sentinel``. Lists and tuples are walked element-wise; scalars pass
    through. The returned structure is always a fresh object, so callers may
    mutate it without affecting their input.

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
    "NON_SECRET_KEYS",
    "REDACTED",
    "REDACTED_OUTPUT",
    "SENSITIVE_KEY_PATTERNS",
    "URL_KEYS",
    "is_masked_url",
    "is_sensitive",
    "mask_url",
    "redact",
    "scrub",
]
