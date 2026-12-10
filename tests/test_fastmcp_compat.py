"""The FastMCP internals this server uses are present, and used in one place only.

``src/mcp_unifi/_fastmcp_compat.py`` holds every private FastMCP name the
server depends on. A FastMCP upgrade that removes an imported one fails the
whole run at collection, with an ``ImportError`` at that module's import line
(every test imports the server). One that keeps the names but changes how
they are called, or changes the registry shape, fails the tests here.

What the confinement scan cannot see: a private name reached through
``getattr`` with a computed string, or through an attribute other than those
in :data:`PRIVATE_ATTRIBUTES` on an object that is not a module alias.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from mcp_unifi import _fastmcp_compat as compat
from mcp_unifi.config import Settings
from mcp_unifi.server import build_server

SRC = Path(__file__).resolve().parent.parent / "src" / "mcp_unifi"

#: The private FastMCP names the compat module imports. A bump that drops one
#: fails test_every_private_name_still_exists with its name in the message.
PRIVATE_NAMES = {
    "fastmcp.tools.function_tool": ("_strict_input_validation", "_validate_input"),
}

#: Private attributes of a FastMCP object the compat module reads.
PRIVATE_ATTRIBUTES = ("_local_provider", "_components")


@pytest.mark.parametrize(("module", "names"), sorted(PRIVATE_NAMES.items()))
def test_every_private_name_still_exists(module: str, names: tuple[str, ...]) -> None:
    import importlib

    mod = importlib.import_module(module)
    missing = [n for n in names if not hasattr(mod, n)]
    assert not missing, (
        f"FastMCP no longer has {missing} in {module}. Update "
        f"src/mcp_unifi/_fastmcp_compat.py (approval's schema check depends on it)."
    )


def test_validate_input_keeps_its_signature() -> None:
    """How approval.schema_error calls it: validate_input(adapter, args, strict=...)."""
    params = inspect.signature(compat.validate_input).parameters
    positional = [
        p for p in params.values() if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
    ]
    assert len(positional) == 2, list(params)  # called positionally; names are FastMCP's
    assert params["strict"].kind is inspect.Parameter.KEYWORD_ONLY
    assert not inspect.signature(compat.strict_input_validation).parameters
    assert compat.strict_input_validation() in (True, None)

    def tool(name: str, count: int = 1) -> None:
        return None

    adapter: TypeAdapter[object] = TypeAdapter(tool)
    compat.validate_input(adapter, {"name": "x"}, strict=False)
    with pytest.raises(Exception, match="count"):
        compat.validate_input(adapter, {"name": "x", "count": "not a number"}, strict=True)


def test_registered_tools_reads_the_registration() -> None:
    server = build_server(Settings(stub_mode=True, log_format="text", auth_required=False))
    names = {getattr(t, "name", "") for t in compat.registered_tools(server)}
    assert {"list_networks", "create_vlan", "confirm_destructive_action"} <= names, (
        "registered_tools() no longer sees FastMCP's tools: the private shape it reads "
        f"({'.'.join(PRIVATE_ATTRIBUTES)}) changed. Update src/mcp_unifi/_fastmcp_compat.py."
    )


def _is_private(name: str) -> bool:
    return name.startswith("_") and not name.startswith("__")


def _framework(module: str) -> bool:
    return module.split(".")[0] in {"fastmcp", "mcp"}


def _private_fastmcp_uses(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[str] = []
    #: Local names bound to a fastmcp or mcp module (``import fastmcp.x as ft``).
    aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if _framework(a.name):
                    if any(_is_private(part) for part in a.name.split(".")):
                        found.append(a.name)
                    aliases.add(a.asname or a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and _framework(node.module or ""):
            module = node.module or ""
            if any(_is_private(part) for part in module.split(".")):
                found.append(module)
            found += [f"{module}.{a.name}" for a in node.names if _is_private(a.name)]
            aliases.update(a.asname or a.name for a in node.names if not _is_private(a.name))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if node.attr in PRIVATE_ATTRIBUTES:
                found.append(node.attr)
            elif (
                _is_private(node.attr)
                and isinstance(node.value, ast.Name)
                and node.value.id in aliases
            ):
                found.append(f"{node.value.id}.{node.attr}")
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value in PRIVATE_ATTRIBUTES
        ):
            found.append(node.value)
    return found


def test_no_other_module_reaches_into_fastmcp() -> None:
    offenders = {
        str(path.relative_to(SRC)): uses
        for path in sorted(SRC.rglob("*.py"))
        if path.name != "_fastmcp_compat.py" and (uses := _private_fastmcp_uses(path))
    }
    assert offenders == {}, (
        f"use the FastMCP internals through src/mcp_unifi/_fastmcp_compat.py only: {offenders}"
    )


def test_the_scan_sees_the_compat_module() -> None:
    """Non-vacuous: the scanner finds the uses it exists to confine."""
    uses = _private_fastmcp_uses(SRC / "_fastmcp_compat.py")
    assert "fastmcp.tools.function_tool._validate_input" in uses
    assert "_local_provider" in uses


def test_the_scan_sees_aliases_and_private_modules(tmp_path: Path) -> None:
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import fastmcp.tools.function_tool as ft\n"
        "from fastmcp.server import _private_bits\n"
        "from mcp import _internal\n"
        "ft._validate_input\n",
        encoding="utf-8",
    )
    uses = _private_fastmcp_uses(probe)
    assert "ft._validate_input" in uses
    assert "fastmcp.server._private_bits" in uses
    assert "mcp._internal" in uses
