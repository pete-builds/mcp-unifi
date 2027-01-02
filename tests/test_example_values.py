"""Examples use documentation values: every MAC address is a made-up one."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

#: ``00:00:5e:00:53`` is the range RFC 9542 reserves for documentation. Use it for
#: a new example. The others are patterns that nobody reads as a device.
EXAMPLE_PREFIXES = ("00005e0053", "aabbcc", "1122334455", "000000000000", "ffffffffffff")

#: Six pairs with ``:`` or ``-`` between them, or Cisco's three groups of four.
MAC_RE = re.compile(
    r"(?<![0-9a-f:-])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f:-])"
    r"|(?<![0-9a-f.])(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}(?![0-9a-f.])",
    re.IGNORECASE,
)


def _other_macs(text: str) -> list[str]:
    return [
        mac
        for mac in MAC_RE.findall(text)
        if not re.sub("[:.-]", "", mac).lower().startswith(EXAMPLE_PREFIXES)
    ]


def test_docs_and_source_show_only_example_macs() -> None:
    paths = [REPO_ROOT / "README.md"]
    for folder, kinds in {
        "docs": {".md", ".mdx", ".json"},
        "src": {".py"},
        "evals": {".py", ".yaml", ".md"},
    }.items():
        paths += [
            path
            for path in (REPO_ROOT / folder).rglob("*")
            if path.suffix in kinds and "node_modules" not in path.parts
        ]
    texts = {str(p.relative_to(REPO_ROOT)): p.read_text(encoding="utf-8") for p in paths}
    assert sum(len(MAC_RE.findall(text)) for text in texts.values()) > 50, "nothing was read"
    offences = {name: macs for name, text in texts.items() if (macs := _other_macs(text))}
    assert not offences, f"use a MAC from 00:00:5e:00:53:00 to :ff in an example: {offences}"


@pytest.mark.parametrize("mac", ["04:00:0c:01:02:03", "04-00-0C-01-02-03", "0400.0c01.0203"])
def test_the_check_finds_another_mac_in_any_notation(mac: str) -> None:
    assert _other_macs(f'Example: block_client(mac="{mac}") or 00:00:5e:00:53:10') == [mac]
