"""Examples that a user reads show documentation MAC addresses only.

Covers ``docs/``, ``README.md`` and the docstrings of the tool modules, which
become the tool descriptions. Tests, evals and simulator records are not covered.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

#: ``00:00:5e:00:53`` is the range RFC 9542 reserves for documentation. Use it for
#: a new example. The others are patterns that nobody reads as a device.
EXAMPLE_PREFIXES = ("00005e0053", "aabbcc", "1122334455")

#: Six pairs with ``:`` or ``-`` between them, Cisco's three groups of four,
#: or 12 digits in quotes. Without quotes, 12 digits are a help article's number.
MAC_RE = re.compile(
    r"(?<![0-9a-f:-])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f:-])"
    r"|(?<![0-9a-f.])(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}(?![0-9a-f.])"
    r"|(?<=[\"'`])[0-9a-f]{12}(?=[\"'`])",
    re.IGNORECASE,
)


def _other_macs(text: str) -> list[str]:
    return [
        mac
        for mac in MAC_RE.findall(text)
        if not re.sub("[:.-]", "", mac).lower().startswith(EXAMPLE_PREFIXES)
    ]


def _docstrings(source: str) -> str:
    kinds = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    nodes = [node for node in ast.walk(ast.parse(source)) if isinstance(node, kinds)]
    return "\n".join(ast.get_docstring(node) or "" for node in nodes)


def test_docs_and_tool_docstrings_show_only_documentation_macs() -> None:
    pages = [REPO_ROOT / "README.md"] + [
        path
        for path in (REPO_ROOT / "docs").rglob("*")
        if path.suffix in {".md", ".mdx", ".json"} and "node_modules" not in path.parts
    ]
    modules = list((REPO_ROOT / "src/mcp_unifi/modules").rglob("*.py"))
    texts = {path: path.read_text(encoding="utf-8") for path in pages}
    texts |= {path: _docstrings(path.read_text(encoding="utf-8")) for path in modules}
    for group in (pages, modules):
        assert any(MAC_RE.search(texts[path]) for path in group), "no example was read"
    offences = {
        str(path.relative_to(REPO_ROOT)): macs
        for path, text in texts.items()
        if (macs := _other_macs(text))
    }
    assert not offences, f"use a MAC from 00:00:5e:00:53:00 to :ff in an example: {offences}"


@pytest.mark.parametrize(
    "mac", ["04:00:0c:01:02:03", "04-00-0C-01-02-03", "0400.0c01.0203", "04000c010203"]
)
def test_the_check_finds_another_mac_in_any_notation(mac: str) -> None:
    assert _other_macs(f'Example: block_client(mac="{mac}") or 00:00:5e:00:53:10') == [mac]
