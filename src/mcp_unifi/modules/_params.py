"""Reusable bounded parameter types for tool signatures.

FastMCP derives each tool's JSON input schema from its function signature, so
annotating a parameter as ``Annotated[str, Field(max_length=N)]`` publishes a
``maxLength`` constraint in the tool's input schema. That bounds free-text and
secret inputs before they reach the UniFi controller: an unbounded ``name`` or
``passphrase`` would otherwise be forwarded verbatim, and a multi-kilobyte
value could trigger upstream truncation or errors. The docstring-derived
parameter description is preserved alongside the constraint.

Bounds are deliberately generous (they only reject clearly-junk oversized
input), so they never break a legitimate call. Identifier-style params
(``*_id``, ``mac``, ``controller``) are intentionally not bounded here: they are
structurally validated downstream (registry lookup, path resolution) and are not
free text stored on the controller.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BeforeValidator, Field

# Short human labels stored on the controller (network/WLAN/rule/profile names,
# network purpose). Generous cap well above any real UniFi name length.
BoundedName = Annotated[str, Field(max_length=128)]

# WLAN SSID. 802.11 caps the SSID element at 32 octets.
BoundedSsid = Annotated[str, Field(max_length=32)]

# Secrets: WPA passphrases, Dynamic DNS passwords. WPA2-PSK maxes at 63 chars;
# the headroom covers WPA3/enterprise-style longer secrets.
BoundedSecret = Annotated[str, Field(max_length=128)]

# Hostnames, FQDNs, DNS records, and provider update URLs. DNS names cap at 253.
BoundedHostname = Annotated[str, Field(max_length=253)]

# A client's free-text note (the controller's ``note`` field on a user
# record). Longer than a name, still bounded.
BoundedNote = Annotated[str, Field(max_length=1024)]

# General short free text (reasons, provider logins, schedule expressions).
BoundedText = Annotated[str, Field(max_length=256)]

# A declared desired-state YAML spec passed to the drift auditor. Large by
# design, but still bounded so a runaway blob is rejected at the schema.
BoundedYaml = Annotated[str, Field(max_length=200_000)]

# A full config-backup JSON blob passed to the restore tool. Bounded high.
BoundedJson = Annotated[str, Field(max_length=5_000_000)]

# ---------------------------------------------------------------------------
# Enums and numeric bounds
# ---------------------------------------------------------------------------
#
# Each type below publishes, in the tool's input schema, a set or a range the
# tool body already enforces (or that the controller defines). The body keeps
# its own check: a call that reaches the function directly, a test or another
# tool, is refused the same way it always was. What the schema adds is that a
# client sees the valid values up front and a bad value is refused before the
# tool runs. ``tests/test_token_surface.py`` ties each one to the body's own
# constant, so the two cannot drift apart.
#
# Where a body folds case and whitespace before checking (``"5G"`` and
# ``" tcp "`` work today), the type folds the same way first, so the server
# accepts exactly what it accepted before. The schema lists the canonical
# spelling only.


def _fold_lower(value: Any) -> Any:
    """``" 5G "`` -> ``"5g"``: the fold the tool body applies before its check."""
    return value.strip().lower() if isinstance(value, str) else value


def _fold_upper(value: Any) -> Any:
    """``" ipv4 "`` -> ``"IPV4"``: the fold the tool body applies before its check."""
    return value.strip().upper() if isinstance(value, str) else value


def _int_if_numeric(value: Any) -> Any:
    """``"80"`` -> ``80``: the coercion an ``int`` parameter always applied.

    A ``Literal`` of ints matches exactly, so without this a numeric string
    that the plain ``int`` signature accepted would be refused.
    """
    if isinstance(value, str):
        text = value.strip()
        if text.lstrip("-").isdigit():
            return int(text)
    return value


FoldLower = BeforeValidator(_fold_lower)
FoldUpper = BeforeValidator(_fold_upper)
IntIfNumeric = BeforeValidator(_int_if_numeric)

# Log and event look-back windows, in hours: 1 to 720 (30 days) everywhere.
LookbackHours = Annotated[int, Field(ge=1, le=720)]

# How many records a list or log tool returns: 1 to 1000 everywhere.
ResultLimit = Annotated[int, Field(ge=1, le=1000)]

# A VLAN a create tool will write. 802.1Q allows 1 to 4094; 1 is the untagged
# default network, which no tool here creates, so the bodies refuse it.
VlanId = Annotated[int, Field(ge=2, le=4094)]

# Static route administrative distance.
RouteDistance = Annotated[int, Field(ge=1, le=255)]

# A switch port index. Port tables are 1-based.
PortIndex = Annotated[int, Field(ge=1)]

# Radio band: friendly names and the controller's raw radio ids.
RadioBand = Annotated[Literal["2g", "5g", "6g", "ng", "na", "6e"], FoldLower]

# ``set_radio_tx_power`` modes.
TxPowerMode = Annotated[Literal["auto", "high", "medium", "low", "custom"], FoldLower]

# Channel width in MHz; 0 leaves the width unchanged. ``"80"`` is accepted as
# 80, as it was when the parameter was a plain ``int``.
ChannelWidth = Annotated[Literal[0, 20, 40, 80, 160, 240, 320], IntIfNumeric]

# Minimum-RSSI threshold in dBm; 0 means "not supplied".
MinRssiDbm = Annotated[int, Field(ge=-100, le=0)]

# Status LED and Etherlighting settings; "" and None leave the field unchanged.
LedState = Annotated[Literal["", "default", "on", "off"], FoldLower]
LedBrightness = Annotated[int, Field(ge=0, le=100)]
EtherlightingMode = Annotated[Literal["", "speed", "network"], FoldLower]
EtherlightingBehavior = Annotated[Literal["", "steady", "breath"], FoldLower]
EtherlightingLedMode = Annotated[Literal["", "etherlighting", "standard"], FoldLower]
EtherlightingBrightness = Annotated[int, Field(ge=1, le=100)]

# Switch touchscreen settings; None leaves the field unchanged.
ScreenBrightness = Annotated[int, Field(ge=1, le=100)]
ScreenIdleTimeout = Annotated[int, Field(ge=10, le=3600)]
ScreenRotation = Literal[0, 90, 180, 270]

# Legacy firewall group types.
FirewallGroupType = Annotated[
    Literal["address-group", "ipv6-address-group", "port-group"], FoldLower
]

# Zone-Based Firewall policy fields.
PolicyAction = Annotated[Literal["allow", "block", "reject"], FoldLower]
PolicyActionOrKeep = Annotated[Literal["", "allow", "block", "reject"], FoldLower]
PolicyProtocol = Annotated[Literal["all", "tcp", "udp", "tcp_udp", "icmp", "icmpv6"], FoldLower]
PolicyIpVersion = Annotated[Literal["IPV4", "IPV6", "IPV4_AND_IPV6"], FoldUpper]

# IPv6 settings; "" leaves the field unchanged.
WanV6ConnectionType = Annotated[Literal["", "disabled", "dhcpv6", "pppoe", "static"], FoldLower]
WanV6PrefixDelegation = Annotated[Literal["", "none", "prefix-delegation", "pd"], FoldLower]
V6DnsPreference = Annotated[Literal["", "auto", "manual"], FoldLower]
LanV6InterfaceType = Annotated[Literal["", "none", "pd", "static"], FoldLower]
LanV6AddressAssignment = Annotated[Literal["", "slaac", "dhcpv6"], FoldLower]

# Sub-prefix id carved from a delegated prefix: -1 means "not supplied", and a
# /48, the largest delegation, holds ids 0 to 65535.
PrefixId = Annotated[int, Field(ge=-1, le=65535)]

# Threat Management mode; "" keeps the current mode.
ThreatMode = Literal["", "off", "ids", "ips"]

# Guest portal authentication mode.
GuestPortalAuth = Literal["none", "hotspot", "custom"]

# A duration in whole minutes that must be positive.
PositiveMinutes = Annotated[int, Field(ge=1)]

# A whole number of days that cannot be negative.
NonNegativeDays = Annotated[int, Field(ge=0)]

# Protect motion sensitivity.
MotionSensitivity = Annotated[int, Field(ge=0, le=100)]

# Protect chime ring settings, per doorbell.
ChimeVolume = Annotated[int, Field(ge=0, le=100)]
ChimeRepeats = Annotated[int, Field(ge=1, le=6)]

# Protect recording modes and smart-detection types.
RecordingMode = Literal["always", "motion", "never"]
SmartDetectType = Literal["person", "vehicle", "animal", "package"]

# Access filters; "" means any.
CredentialTypeFilter = Literal["", "nfc", "pin", "mobile"]
AccessResultFilter = Literal["", "granted", "denied"]

__all__ = [
    "AccessResultFilter",
    "BoundedHostname",
    "BoundedJson",
    "BoundedName",
    "BoundedNote",
    "BoundedSecret",
    "BoundedSsid",
    "BoundedText",
    "BoundedYaml",
    "ChannelWidth",
    "ChimeRepeats",
    "ChimeVolume",
    "CredentialTypeFilter",
    "EtherlightingBehavior",
    "EtherlightingBrightness",
    "EtherlightingLedMode",
    "EtherlightingMode",
    "FirewallGroupType",
    "FoldLower",
    "FoldUpper",
    "GuestPortalAuth",
    "IntIfNumeric",
    "LanV6AddressAssignment",
    "LanV6InterfaceType",
    "LedBrightness",
    "LedState",
    "LookbackHours",
    "MinRssiDbm",
    "MotionSensitivity",
    "NonNegativeDays",
    "PolicyAction",
    "PolicyActionOrKeep",
    "PolicyIpVersion",
    "PolicyProtocol",
    "PortIndex",
    "PositiveMinutes",
    "PrefixId",
    "RadioBand",
    "RecordingMode",
    "ResultLimit",
    "RouteDistance",
    "ScreenBrightness",
    "ScreenIdleTimeout",
    "ScreenRotation",
    "SmartDetectType",
    "ThreatMode",
    "TxPowerMode",
    "V6DnsPreference",
    "VlanId",
    "WanV6ConnectionType",
    "WanV6PrefixDelegation",
]
