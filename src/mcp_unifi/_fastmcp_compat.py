"""Every FastMCP internal this server depends on, and nothing else.

FastMCP is pinned exactly (``pyproject.toml``), so production cannot change
under these. The risk is the next version bump: a renamed private function
used to fail inside the approval gate or the module loader, far from its
cause. Kept here, a removed name fails at this module's import line, a
changed signature or registry shape fails ``tests/test_fastmcp_compat.py``,
and ``test_no_other_module_reaches_into_fastmcp`` keeps new uses from
spreading.

What is here, and why there is no public equivalent:

* :func:`validate_input` and :func:`strict_input_validation` are how FastMCP
  validates a tool's arguments. The approval gate (``approval.schema_error``)
  validates the same way before it asks a person anything, so a change the
  schema would refuse is never shown to them. FastMCP exposes no public
  validator for a tool's arguments.
* :func:`registered_tools` reads the local provider's component map.
  Registration is synchronous and the public ``list_tools`` is async and goes
  through middleware, but the module loader must tag each tool as it is
  registered, before the server runs.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from fastmcp.tools.function_tool import _strict_input_validation, _validate_input

if TYPE_CHECKING:
    from fastmcp import FastMCP

#: FastMCP's argument validator: ``validate_input(type_adapter, arguments, strict=...)``.
validate_input = _validate_input

#: Whether FastMCP validates tool arguments strictly (its global setting).
strict_input_validation = _strict_input_validation


def registered_tools(mcp: FastMCP) -> list[Any]:
    """The tool objects registered on ``mcp`` so far, in registration order.

    Reads ``_local_provider._components``, which FastMCP keys by
    ``"tool:<name>@<version>"``. Returns an empty list if that shape is gone;
    the module loader treats an empty list after registering as an error, so
    a FastMCP change here stops startup instead of leaving tools untagged.
    """
    provider = getattr(mcp, "_local_provider", None)
    if provider is None:
        return []
    components = getattr(provider, "_components", None)
    if components is None:
        return []
    return [
        obj for key, obj in components.items() if isinstance(key, str) and key.startswith("tool:")
    ]


__all__ = ["registered_tools", "strict_input_validation", "validate_input"]
