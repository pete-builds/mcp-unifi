"""Tests for ``mcp_unifi.clients.mac``: one normal form for every MAC lookup."""

from __future__ import annotations

import pytest

from mcp_unifi.clients.mac import is_mac, normalize_mac, same_mac


@pytest.mark.parametrize(
    "typed",
    [
        "00:00:5e:00:53:02",
        "00:00:5E:00:53:02",
        "00-00-5e-00-53-02",
        "00-00-5E-00-53-02",
        "0000.5e00.5302",
        "00005E005302",
        "  00:00:5e:00:53:02\n",
    ],
)
def test_every_common_form_normalises_to_the_controller_form(typed: str) -> None:
    assert normalize_mac(typed) == "00:00:5e:00:53:02"
    assert is_mac(typed)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "not-a-mac",
        "00:00:5e:00:53",  # five octets
        "00:00-5e:00:53:02",  # mixed separators
        "00:00:5e:00:53:0g",  # not hex
        "00005e00530",  # eleven digits
    ],
)
def test_anything_else_is_only_trimmed_and_lowered(value: str) -> None:
    assert normalize_mac(value) == value.strip().lower()
    # is_mac and normalize_mac share their patterns: whatever is not
    # reshaped is not a MAC, so a tool refuses it instead of finding nothing.
    assert not is_mac(value)


def test_same_mac() -> None:
    assert same_mac("00:00:5e:00:53:02", "00-00-5E-00-53-02")
    assert not same_mac("00:00:5e:00:53:02", "00:00:5e:00:53:03")
    # Two empty values are not "the same device".
    assert not same_mac("", "")
    assert not same_mac(None, "")
