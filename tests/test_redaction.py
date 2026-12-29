"""Regression tests for :mod:`mcp_unifi.redaction`.

Two things are pinned here, and they fail for different reasons if the
hardening regresses:

1. **Pattern coverage.** ``SENSITIVE_KEY_PATTERNS`` is matched by substring, so
   ``psk`` catches ``wpa_psk`` and misses ``x_ipsec_pre_shared_key`` entirely —
   the spelling has to be listed explicitly. The negative case matters just as
   much: ``radiusprofile_id`` is a *reference*, and a bare ``radius`` pattern
   would redact it and break every tool that resolves a RADIUS profile by id.

2. **Wiring.** ``redact`` is inert unless a read path calls it. The per-tool
   tests live next to their modules (``tests/network/`` and ``tests/access/``);
   what is asserted here is the rule those tests enforce.
"""

from __future__ import annotations

import string
from urllib.parse import quote

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_unifi.redaction import (
    FREE_TEXT_KEYS,
    REDACTED,
    REDACTED_OUTPUT,
    REDACTION_MARKERS,
    is_sensitive,
    masked_fields,
    redact,
    scrub,
)

# Field names taken from real UniFi controller records. The comment on each is
# the record type it appears on, because "is this a real field" is the question
# a reader will have first.
SECRET_KEYS = [
    "x_passphrase",  # wlanconf: WPA pre-shared key
    "x_ipsec_pre_shared_key",  # networkconf: site-to-site IPsec PSK
    "x_preshared_key",  # networkconf: WireGuard peer pre-shared key
    "x_private_key",  # networkconf: WireGuard server private key
    "x_secret",  # radiusprofile: RADIUS shared secret
    "radius_secret",  # networkconf: RADIUS secret on a VPN network
    "wpa_psk",  # wlanconf (legacy spelling)
    "x_password",  # dynamicdns: provider password
    "x_authkey",  # device: management/inform key
    "x_inform_authkey",  # device: inform auth key (some firmware)
    "x_vwirekey",  # device: vwire (wireless mesh uplink) key
    "x_ssh_sha512passwd",  # device: stored SSH password hash
    "pass_code",  # access visitor: the code that opens the door
    "passcode",  # access visitor (alternate spelling)
    "x_ca_key",  # networkconf: OpenVPN CA private key (issue #124)
    "x_server_key",  # networkconf: OpenVPN server private key
    "x_dh_key",  # networkconf: OpenVPN Diffie-Hellman parameters
    "x_shared_client_key",  # networkconf: OpenVPN shared client key
    "x_auth_key",  # networkconf: OpenVPN TLS auth key (not the device x_authkey)
    "x_iapp_key",  # wlanconf: IAPP (inter-AP roaming) key, leaked until 0.26.1
    "private_preshared_keys",  # wlanconf: the per-client PSK list
    "backup_json",  # restore_config argument: a whole backup, pasted by the caller
    "pin_code",  # access credential: the PIN itself
    "card_id",  # access credential: the NFC card number a cloner needs
    "nfc_id",  # access credential (alternate spelling)
    "rtspAlias",  # protect camera channel: the bearer secret in the stream URL
    "shareLink",  # protect camera streamSharing: the public link itself
    "rtspUrl",  # protect camera channel: the stream URL with the alias in it
    "api_key",
    "X-API-Key",  # the header spelling; api_key does not contain it
    "auth_token",
    "client_secret",
    "openvpn_configuration",  # networkconf: a VPN client's whole .ovpn, keys inline
    "wireguard_client_configuration_file",  # networkconf: the whole .conf, PrivateKey in it
    "x_wep",  # wlanconf: WEP key
    "syslog_key",  # device: remote syslog encryption key
    "x_quickpay_apikey",  # guest_access setting: payment gateway credentials
    "x_merchantwarrior_apikey",
    "x_authorize_transactionkey",
    "x_paypal_signature",
]

# Fields that look adjacent to a secret but are references, labels, or
# booleans. Redacting any of these is a bug: callers resolve them. Each entry
# is the concrete near-miss that ruled out a broader pattern — see the
# rejected-candidates list in ``mcp_unifi.redaction``.
NON_SECRET_KEYS = [
    # ruled out a bare ``radius`` pattern
    "radiusprofile_id",
    "radius_profile_name",
    # ruled out ``key`` / ``_key``
    "setting_key",  # echoed by every set_* preview envelope
    "public_key",  # WireGuard peer public key — the caller needs it
    "keys_added",  # guest-portal diff
    "keys_lost",
    # ruled out a bare ``auth`` pattern (hence ``authkey``)
    "auth",  # guest portal: "none" / "hotspot"
    "auth_required",
    # ruled out a bare ``pin`` pattern
    "pin_length",  # access credential: digits in the PIN, not the PIN
    # ruled out a bare ``rtsp`` pattern: a flag, not the stream
    "isRtspEnabled",
    "mapping",  # substring-matches "pin" straight through the middle
    # ruled out a bare ``code`` pattern (hence the exact pass-code spellings)
    "status_code",
    "country_code",
    # OpenVPN certificates are public material; only the keys are secret
    "x_ca_crt",
    "x_server_crt",
    # a flag that contains ``secret``: the backup envelope's boolean. Pinned
    # by NON_SECRET_KEYS, since no narrower pattern than ``secret`` exists.
    "secrets_stripped",
    # the paths file-backed secrets are read from, reported at startup. The
    # path is a reference; the contents never reach a record.
    "api_key_file",
    "access_api_key_file",
    "os_password_file",
    "auth_token_file",
    # a flag that contains ``preshared_key``: whether per-client PSKs are on
    "private_preshared_keys_enabled",
    # the name of an uploaded VPN client file, not its contents
    "openvpn_configuration_filename",
    "wireguard_client_configuration_filename",
    "wep_idx",
    # identity and shape
    "x_ipsec_esp_dh_group",
    "wpa_mode",
    "security",
    "name",
    "_id",
    "vpn_type",
    "networkconf_id",
    "enabled",
]


@pytest.mark.parametrize("key", SECRET_KEYS)
def test_is_sensitive_matches_secret_keys(key: str) -> None:
    assert is_sensitive(key) is True
    assert is_sensitive(key.upper()) is True, "matching must be case-insensitive"


@pytest.mark.parametrize("key", NON_SECRET_KEYS)
def test_is_sensitive_leaves_references_alone(key: str) -> None:
    assert is_sensitive(key) is False


def test_redact_covers_a_full_vpn_network_record() -> None:
    """The record shape that motivated this: a site-to-site + WireGuard network.

    Before the fix this returned every key intact except ``x_private_key``:
    ``psk`` does not appear in ``x_ipsec_pre_shared_key`` or
    ``x_preshared_key``, so both went out in cleartext.
    """
    record = {
        "_id": "6501f0a1b2c3d4e5f6a7b8c9",
        "name": "Site-to-Site",
        "purpose": "site-vpn",
        "vpn_type": "ipsec-vpn",
        "x_ipsec_pre_shared_key": "ipsec-psk-do-not-leak",
        "x_preshared_key": "wireguard-psk-do-not-leak",
        "x_private_key": "wireguard-private-do-not-leak",
        "x_secret": "radius-shared-secret-do-not-leak",
        "radius_secret": "radius-secret-do-not-leak",
        "radiusprofile_id": "6501aaaabbbbccccdddd0001",
        "enabled": True,
    }

    out = redact(record)

    for key in (
        "x_ipsec_pre_shared_key",
        "x_preshared_key",
        "x_private_key",
        "x_secret",
        "radius_secret",
    ):
        assert out[key] == REDACTED_OUTPUT, f"{key} was not redacted"

    # References and identity survive untouched.
    assert out["radiusprofile_id"] == "6501aaaabbbbccccdddd0001"
    assert out["name"] == "Site-to-Site"
    assert out["vpn_type"] == "ipsec-vpn"
    assert out["enabled"] is True

    # And no secret value survives anywhere in the structure.
    assert "do-not-leak" not in repr(out)


def test_redact_covers_a_full_openvpn_network_record() -> None:
    """A ``remote-user-vpn`` network on UniFi OS 5.1 carries the whole OpenVPN
    PKI. Reported from a live deployment (issue #124): every one of the five
    key fields went out in cleartext because none of them contains a listed
    substring. The certificates beside them are public and must stay.
    """
    record = {
        "_id": "n-ovpn",
        "name": "Remote Users",
        "purpose": "remote-user-vpn",
        "vpn_type": "openvpn-server",
        "x_ca_crt": "-----BEGIN CERTIFICATE-----ca",
        "x_ca_key": "-----BEGIN PRIVATE KEY-----ca",
        "x_server_crt": "-----BEGIN CERTIFICATE-----srv",
        "x_server_key": "-----BEGIN PRIVATE KEY-----srv",
        "x_dh_key": "-----BEGIN DH PARAMETERS-----",
        "x_shared_client_key": "-----BEGIN PRIVATE KEY-----client",
        "x_auth_key": "-----BEGIN OpenVPN Static key V1-----",
    }
    out = redact(record)
    for key in ("x_ca_key", "x_server_key", "x_dh_key", "x_shared_client_key", "x_auth_key"):
        assert out[key] == REDACTED_OUTPUT, f"{key} leaked"
    assert out["x_ca_crt"] == record["x_ca_crt"]
    assert out["x_server_crt"] == record["x_server_crt"]
    assert out["name"] == "Remote Users"
    assert "PRIVATE KEY" not in str({k: v for k, v in out.items() if k.endswith("_key")})


def test_redact_walks_nested_and_listed_records() -> None:
    """Read paths hand back lists of records and section-grouped dicts."""
    payload = {
        "controller": "default",
        "networks": [
            {"name": "A", "x_ipsec_pre_shared_key": "leak-a"},
            {"name": "B", "x_preshared_key": "leak-b"},
        ],
        "vpn": {"x_private_key": "leak-c"},
        "raw": ({"x_secret": "leak-d"},),
    }

    out = redact(payload)

    assert out["networks"][0]["x_ipsec_pre_shared_key"] == REDACTED_OUTPUT
    assert out["networks"][1]["x_preshared_key"] == REDACTED_OUTPUT
    assert out["vpn"]["x_private_key"] == REDACTED_OUTPUT
    assert out["raw"][0]["x_secret"] == REDACTED_OUTPUT
    assert isinstance(out["raw"], tuple)
    assert "leak" not in repr(out)


def test_redact_covers_access_credentials_and_protect_stream_handles() -> None:
    """A PIN, a card number and a camera stream URL are credentials, not labels."""
    record = {
        "credentials": [
            {"id": "c1", "type": "pin", "pin_code": "482913", "pin_length": 6},
            {"id": "c2", "type": "nfc", "card_id": "04A2B9C1D2", "nfc_id": "04A2B9C1D2"},
        ],
        "camera": {
            "id": "cam1",
            "channels": [
                {
                    "id": 0,
                    "isRtspEnabled": True,
                    "rtspAlias": "Zq81mWv3",
                    "rtspUrl": "rtsps://192.0.2.1:7441/Zq81mWv3",
                }
            ],
        },
    }
    out = redact(record)
    pin, nfc = out["credentials"]
    channel = out["camera"]["channels"][0]
    assert pin["pin_code"] == REDACTED_OUTPUT
    assert pin["pin_length"] == 6
    assert nfc["card_id"] == REDACTED_OUTPUT
    assert nfc["nfc_id"] == REDACTED_OUTPUT
    assert channel["rtspAlias"] == REDACTED_OUTPUT
    assert channel["rtspUrl"] == REDACTED_OUTPUT
    assert channel["isRtspEnabled"] is True
    # The handles a caller passes back stay visible.
    assert pin["id"] == "c1"
    assert out["camera"]["id"] == "cam1"
    for secret in ("482913", "04A2B9C1D2", "Zq81mWv3"):
        assert secret not in str(out)


def test_redact_does_not_mutate_its_input() -> None:
    record = {"x_preshared_key": "still-here"}
    redact(record)
    assert record["x_preshared_key"] == "still-here"


def test_redact_covers_a_full_device_record() -> None:
    """A device record's credentials matched no pattern at all until 0.19.3.

    This is the failure mode worth naming: ``list_devices`` could have been
    wrapped in ``redact`` and the diff would have looked like a fix, while
    ``x_authkey`` and ``x_vwirekey`` went out in cleartext exactly as before —
    ``psk``, ``secret``, ``token``, ``private_key`` and the rest all miss both
    spellings. Wiring without a matching pattern is a no-op that reads as
    coverage.
    """
    record = {
        "_id": "6501f0a1b2c3d4e5f6a7b8c9",
        "mac": "f4:e2:c6:00:00:02",
        "name": "Garage AP",
        "model": "U6PRO",
        "type": "uap",
        "state": 1,
        "x_authkey": "device-authkey-do-not-leak",
        "x_vwirekey": "device-vwirekey-do-not-leak",
        "x_ssh_sha512passwd": "device-passwd-hash-do-not-leak",
        "x_fingerprint": "aa:bb:cc:dd",
    }

    out = redact(record)

    for key in ("x_authkey", "x_vwirekey", "x_ssh_sha512passwd"):
        assert out[key] == REDACTED_OUTPUT, f"{key} was not redacted"

    # Identity and inventory fields survive; this is redaction, not a drop.
    assert out["mac"] == "f4:e2:c6:00:00:02"
    assert out["name"] == "Garage AP"
    assert out["model"] == "U6PRO"
    assert out["state"] == 1
    # A fingerprint identifies a key without disclosing it, so it stays.
    assert out["x_fingerprint"] == "aa:bb:cc:dd"
    assert "do-not-leak" not in repr(out)


def test_redact_covers_the_api_key_header_spelling() -> None:
    """``api_key`` does not contain ``api-key``, and the docstring said it did.

    Found by the same sweep as the device keys: enumerate every literal dict
    key in ``src/`` and ask which credential-shaped ones ``is_sensitive``
    misses. Request headers are not emitted through a tool response today, so
    this is not a live disclosure — but the log and audit scrubbers run the
    same predicate, and a header dict reaching either of them through an
    exception or an ``extra={}`` would have gone out intact. A pattern list
    whose own docstring overstates it is the failure mode this whole pass is
    about.
    """
    headers = {
        "X-API-Key": "controller-api-key-do-not-leak",
        "X-CSRF-Token": "csrf-do-not-leak",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    out = redact(headers)

    assert out["X-API-Key"] == REDACTED_OUTPUT
    assert out["X-CSRF-Token"] == REDACTED_OUTPUT  # already covered by "token"
    # Non-credential headers are untouched.
    assert out["Content-Type"] == "application/json"
    assert out["Accept"] == "application/json"
    assert "do-not-leak" not in repr(out)


def test_redact_leaves_the_settings_section_name_alone() -> None:
    """``setting_key`` is why there is no ``key`` pattern.

    Every ``set_*`` preview envelope echoes ``{"setting_key": "teleport"}``.
    A ``key`` or ``_key`` pattern would redact that, and the preview would
    stop telling the caller which settings section it was about to write.
    """
    preview = {
        "setting_key": "guest_access",
        "patch": {"auth": "none", "x_password": "portal-password-do-not-leak"},
    }

    out = redact(preview)

    assert out["setting_key"] == "guest_access"
    assert out["patch"]["auth"] == "none"
    assert out["patch"]["x_password"] == REDACTED_OUTPUT
    assert "do-not-leak" not in repr(out)


def test_scrub_uses_the_audit_sentinel() -> None:
    """The audit path keeps ``***`` for backward compatibility."""
    out = scrub({"x_ipsec_pre_shared_key": "leak"})
    assert out["x_ipsec_pre_shared_key"] == REDACTED


MARK = REDACTED_OUTPUT


@pytest.mark.parametrize(
    "url",
    [
        "",
        "ddns.example.net",
        "ddns.example.net:8443",
        "https://ddns.example.net",
        "192.0.2.7",
        "192.0.2.7:8080",
    ],
)
def test_a_plain_host_stays_readable(url: str) -> None:
    assert redact({"server": url}) == {"server": url}
    assert masked_fields({"server": url}) == []


@pytest.mark.parametrize(
    ("url", "masked"),
    [
        ("ddns.example.net/update?hostname=%h&token=S3", f"ddns.example.net/{MARK}"),
        ("https://ddns.example.net:8443/u/S3/", f"https://ddns.example.net:8443/{MARK}"),
        ("ddns.example.net/u#token=S3", f"ddns.example.net/{MARK}"),
        ("ddns.example.net/u&token=S3", f"ddns.example.net/{MARK}"),
        ("ddns.example.net/u;token=S3?ip=%i", f"ddns.example.net/{MARK}"),
        ("ddns.example.net/u%3Ftoken=S3", f"ddns.example.net/{MARK}"),
        ("ddns.example.net/u?S3==", f"ddns.example.net/{MARK}"),
        ("ddns.example.net/u?S3=%i", f"ddns.example.net/{MARK}"),
        ("ddns.example.net?S3", f"ddns.example.net/{MARK}"),
        ("192.0.2.7/u?S3", f"192.0.2.7/{MARK}"),
        # No host that can be trusted: nothing is shown.
        ("https://me:a/S3@ddns.example.net", MARK),
        ("https://me:a#S3@ddns.example.net", MARK),
        ("https:/me:S3@ddns.example.net", MARK),
        ("ddns.example.net/u?mail=me@example.net&k=S3", MARK),
        ("ddns.example.net&token=S3", MARK),
        ("ddns.example.net:S3", MARK),
        ("ddns.example.net\n/S3", MARK),
        ("999.0.2.7/S3", MARK),
        ("S3", MARK),
    ],
)
def test_an_update_url_shows_its_host_and_nothing_else(url: str, masked: str) -> None:
    assert redact({"server": url}) == {"server": masked}
    assert redact({"Server": [url]}) == {"Server": [masked]}
    assert redact({"server": masked}) == {"server": masked}, "masking twice must change nothing"
    assert masked_fields({"server": url}) == []
    for shown in (redact({"SERVER": url}), scrub({"SERVER": url})):
        assert masked_fields(shown) == ["SERVER"]


_SECRET = st.text(alphabet=string.ascii_letters + string.digits + "+/=-_.~%", min_size=8).filter(
    lambda s: not s.isdigit()
)
_JUNK = st.text(alphabet=string.printable + "\u00e9\u200b", max_size=12)
_SCHEME = st.sampled_from(["", "https://", "http://", "https:/", "https:", "//", "HTTPS://"])
_HOST = st.sampled_from(["ddns.example.net", "192.0.2.7", "ddns.example.net:8443", "ddns"])
#: Anything that cannot continue a host name.
_AFTER_HOST = st.sampled_from([*"/?#&;=@:%\\ \n\t,!|", "//", "/?", "%3F", "%2F", "\u200b"])


@settings(derandomize=True, max_examples=1000, deadline=None)
@given(_SCHEME, _HOST, _AFTER_HOST, _JUNK, _SECRET, _JUNK)
def test_a_secret_anywhere_after_the_host_is_never_shown(
    scheme: str, host: str, after: str, before: str, secret: str, rest: str
) -> None:
    record = {"server": f"{scheme}{host}{after}{before}{secret}{rest}"}
    assert secret not in redact(record)["server"]
    assert secret not in scrub(record)["server"]


@settings(derandomize=True, max_examples=1000, deadline=None)
@given(_SCHEME, _JUNK, _SECRET, _JUNK, _HOST, _JUNK)
def test_a_secret_in_a_login_is_never_shown(
    scheme: str, before: str, secret: str, between: str, host: str, rest: str
) -> None:
    record = {"server": f"{scheme}{before}{secret}{between}@{host}{rest}"}
    assert redact(record) == {"server": REDACTED_OUTPUT}


def test_a_server_that_is_not_a_string_is_left_alone() -> None:
    """The speed test record has a ``server`` object."""
    record = {"server": {"city": "New York, NY", "provider": "Ubiquiti"}}
    assert redact(record) == record


@pytest.mark.parametrize("marker", sorted(REDACTION_MARKERS))
def test_a_marker_in_a_secret_field_is_found_at_any_depth(marker: str) -> None:
    assert masked_fields({"X_Passphrase": marker}) == ["X_Passphrase"]
    assert masked_fields({"peers": [{"x_preshared_key": marker}]}) == ["x_preshared_key"]
    assert masked_fields({"private_preshared_keys": [{"password": marker}]}) == [
        "private_preshared_keys"
    ]
    assert masked_fields({"server": f"ddns.example.net/{marker}"}) == ["server"]


def test_only_a_whole_marker_counts() -> None:
    """A real secret or URL may contain the text of a marker."""
    assert (
        masked_fields(
            {
                "x_password": "redacted",
                "x_passphrase": "abc***def",
                "server": "ddns.example.net/redacted/u?k=***",
                "name": "[REDACTED]",
                "x_secret": "[REDACTED]x",
            }
        )
        == []
    )


@pytest.mark.parametrize("marker", sorted(REDACTION_MARKERS))
@pytest.mark.parametrize("spell", [" {} ", "{}\n", "lower", "upper", "quote"])
def test_a_near_copy_of_a_marker_is_refused_too(marker: str, spell: str) -> None:
    """An agent may copy a marker with a space, in other letters, or percent-encoded."""
    changed = {
        "lower": marker.lower(),
        "upper": marker.upper(),
        "quote": quote(marker, safe=""),
    }.get(spell, spell.format(marker))
    assert masked_fields({"x_passphrase": changed}) == ["x_passphrase"]
    assert masked_fields({"server": changed}) == ["server"]
    assert masked_fields({"server": f"ddns.example.net/{changed}"}) == ["server"]


def test_an_x_field_nobody_listed_is_hidden() -> None:
    """The controller names its secrets ``x_...``. A new one must not wait for a list."""
    record = {"X_Next_Firmware_Field": "s3cret", "peers": [{"x_wgkey": "s3cret"}], "name": "Home"}
    assert "s3cret" not in str(redact(record)) + str(scrub(record))
    assert redact(record)["name"] == "Home"


@pytest.mark.parametrize("key", sorted(k for k in NON_SECRET_KEYS if k.startswith("x_")))
def test_an_x_field_known_to_be_public_stays_visible(key: str) -> None:
    assert redact({key: "shown"}) == {key: "shown"}


@pytest.mark.parametrize(
    "text",
    [
        "-----BEGIN PRIVATE KEY-----\nMIIE",
        "client\n<key>\n-----BEGIN RSA PRIVATE KEY-----\nMIIE",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIE",
        "#\n-----BEGIN OpenVPN Static key V1-----\n6acef03f",
        "<tls-crypt-v2>\n-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAbc",
        "[Interface]\r\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
        "[Peer]\n  presharedkey=yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
    ],
)
def test_text_that_holds_a_key_is_hidden_whatever_the_field_is_called(text: str) -> None:
    assert redact({"files": [text]}) == {"files": [REDACTED_OUTPUT]}
    assert scrub({"brand_new_file_field": text}) == {"brand_new_file_field": REDACTED}


@pytest.mark.parametrize(
    "text",
    [
        "-----BEGIN CERTIFICATE-----\nMIID",
        "-----BEGIN PUBLIC KEY-----\nMIIB",
        "PublicKey = qNh/JvdfYBnr9ahMYLFFB4+kJFSx06n5qq49xFZ74DM=",
        "Set PrivateKey in the config file",
        "x_wireguard_private_key was rejected",
    ],
)
def test_public_material_and_prose_stay_visible(text: str) -> None:
    assert redact({"files": text}) == {"files": text}


def test_a_value_hidden_for_its_text_cannot_be_written_back() -> None:
    assert masked_fields({"brand_new_file_field": REDACTED_OUTPUT}) == ["brand_new_file_field"]
    assert masked_fields({"files": ["ok", [REDACTED_OUTPUT]]}) == ["files"]
    assert masked_fields({"wlan_bands": ["2g", "***"]}) == []
    assert masked_fields({"wlan_band": "***"}) == []


@pytest.mark.parametrize("key", sorted(FREE_TEXT_KEYS))
def test_free_text_is_never_replaced(key: str) -> None:
    """A restore writes these fields back, so a marker would destroy the text."""
    text = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
    assert redact({key: text}) == {key: text}
