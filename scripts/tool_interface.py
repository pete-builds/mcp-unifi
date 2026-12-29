"""Guard the public tool interface: find changes that would break an existing client.

A client depends on tool names, parameter names, defaults and accepted values. The snapshot in
``tests/data/tool-interface.json`` holds them as the last release shipped them.
``tests/test_tool_interface.py`` compares it with the generated tool manifest, which CI already
keeps equal to the code. Adding a tool or an optional parameter is fine. Removing, renaming or
narrowing one is not.

Usage:
    python scripts/tool_interface.py            # list breaking changes, exit 1 if there are any
    python scripts/tool_interface.py --write    # refresh the snapshot, part of every release PR
    python scripts/tool_interface.py --write --accept-breaking   # only in a new major version
"""

from __future__ import annotations

import json
import operator
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "docs" / "site" / "src" / "data" / "tool-manifest.json"
SNAPSHOT = ROOT / "tests" / "data" / "tool-interface.json"

#: Lower bounds break a client when they rise, upper bounds when they fall.
LOWER = ("minimum", "exclusiveMinimum", "minLength", "minItems")
UPPER = ("maximum", "exclusiveMaximum", "maxLength", "maxItems")


def _strip(node: Any, *, names: bool = False) -> Any:
    """Drop prose. ``names`` marks a mapping of parameter names, where every key is real."""
    if isinstance(node, dict):
        return {
            key: _strip(value, names=key in ("properties", "$defs") and not names)
            for key, value in node.items()
            if names or key not in ("description", "title")
        }
    return [_strip(item) for item in node] if isinstance(node, list) else node


def interface(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return the part of a tool manifest that a client depends on.

    The manifest's own ``version`` is its file format, so the release comes from pyproject.toml.
    """
    tools = {tool["name"]: _strip(tool["input_schema"]) for tool in manifest["tools"]}
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return {"version": project["version"], "tools": tools}


def _variants(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Split a schema into its accepted types: ``anyOf`` branches and type lists."""
    branches = schema.get("anyOf") or [
        {k: v for k, v in schema.items() if k != "default"}
        | ({"type": kind} if kind is not None else {})
        for kind in (
            schema["type"] if isinstance(schema.get("type"), list) else [schema.get("type")]
        )
    ]
    out = {str(b.get("type", b.get("$ref", "any"))): b for b in branches}
    if "number" in out:  # a number parameter still takes every integer
        out.setdefault("integer", {**out["number"], "type": "integer"})
    return out


def _narrowed(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Return the ways ``new`` accepts less than ``old`` within one type."""
    if "enum" in new and ("enum" not in old or set(old["enum"]) - set(new["enum"])):
        return [f"accepted values narrowed from {old.get('enum', 'any')} to {new['enum']}"]
    out = []
    for keys, tighter in ((LOWER, operator.gt), (UPPER, operator.lt)):
        for key in keys:
            if key in new and (key not in old or tighter(new[key], old[key])):
                out.append(f"{key} tightened from {old.get(key, 'none')} to {new[key]}")
    handled = {"enum", "default", *LOWER, *UPPER}
    rest = [k for k in sorted(set(old) | set(new)) if k not in handled and old.get(k) != new.get(k)]
    # Dropping a rule only widens. Adding or editing one needs a person to look.
    return out + [f"{key} changed" for key in rest if key in new]


def breaking_changes(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Return one line for each change that could break a client written for ``old``."""
    out: list[str] = []
    for name, before in sorted(old["tools"].items()):
        after = new["tools"].get(name)
        if after is None:
            out.append(f"{name}: tool removed or renamed")
            continue
        props, required = after.get("properties", {}), set(after.get("required", []))
        out += [
            f"{name}.{param}: now required"
            for param in sorted(required - set(before.get("required", [])))
        ]
        if before.get("$defs") != after.get("$defs"):
            out.append(f"{name}: a shared definition changed, check it by hand")
        for param, was in before.get("properties", {}).items():
            if param not in props:
                out.append(f"{name}.{param}: parameter removed or renamed")
                continue
            now = props[param]
            optional_before = param not in before.get("required", [])
            if (
                optional_before
                and param not in required
                and was.get("default") != now.get("default")
            ):
                out.append(
                    f"{name}.{param}: default changed from {was.get('default')!r} "
                    f"to {now.get('default')!r}"
                )
            accepted = _variants(now)
            for kind, branch in _variants(was).items():
                if kind in accepted:
                    out += [f"{name}.{param}: {x}" for x in _narrowed(branch, accepted[kind])]
                else:
                    out.append(f"{name}.{param}: no longer accepts {kind}")
    return out


def main(argv: list[str]) -> int:
    current = interface(json.loads(MANIFEST.read_text(encoding="utf-8")))
    broken = []
    new_major = False
    if SNAPSHOT.exists():
        saved = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        broken = breaking_changes(saved, current)
        new_major = int(current["version"].split(".")[0]) > int(saved["version"].split(".")[0])
    for line in broken:
        print(line)
    if broken and "--accept-breaking" in argv and not new_major:
        print("--accept-breaking needs a new major version in pyproject.toml")
        return 1
    if broken and "--accept-breaking" not in argv:
        return 1
    if "--write" in argv:
        SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(current, sort_keys=True, separators=(",", ":"))
        SNAPSHOT.write_text(text.replace('},"', '},\n"') + "\n", encoding="utf-8")
        print(f"wrote {SNAPSHOT.relative_to(ROOT)} for {current['version']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
