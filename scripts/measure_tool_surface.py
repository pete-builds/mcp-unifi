"""Measure what ``tools/list`` costs a client before it calls anything.

Builds the stub server, lists tools through an in-memory MCP client (the same
``ListToolsResult`` a real client receives), and reports:

* total ``tools/list`` result bytes, serialised the way the wire carries it
* description bytes, input schema bytes, output schema bytes, annotation and
  title bytes, summed across tools
* the top N tools by serialised size, with their description and schema shares

Run from the repo root::

    python scripts/measure_tool_surface.py                # default modules
    python scripts/measure_tool_surface.py --modules network,protect,access
    python scripts/measure_tool_surface.py --json > before.json

Byte counts are UTF-8 bytes of compact JSON (``model_dump_json`` with
``by_alias`` and ``exclude_none``), except that description bytes are the
raw UTF-8 text: the JSON escaping of its newlines and quotes is counted under
"other". Tokens are not counted: the ratio depends
on the client's tokenizer, so a reader should apply their own.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from typing import Any


def _compact(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode())


async def _measure(modules: str | None, top: int) -> dict[str, Any]:
    if modules is not None:
        os.environ["MCP_UNIFI_MODULES_ENABLED"] = modules
    from fastmcp import Client
    from mcp import types as mt

    from mcp_unifi.config import Settings
    from mcp_unifi.server import build_server

    settings = Settings(stub_mode=True, log_format="text", mcp_transport="stdio")
    server = build_server(settings)
    async with Client(server) as client:
        tools = await client.list_tools()

    wire = mt.ListToolsResult(tools=tools).model_dump_json(by_alias=True, exclude_none=True)
    rows: list[dict[str, Any]] = []
    totals = {"description": 0, "input_schema": 0, "output_schema": 0, "other": 0}
    for tool in tools:
        dumped = tool.model_dump(by_alias=True, exclude_none=True, mode="json")
        size = _compact(dumped)
        desc = len((tool.description or "").encode())
        schema = _compact(dumped.get("inputSchema", {}))
        out = _compact(dumped["outputSchema"]) if "outputSchema" in dumped else 0
        totals["description"] += desc
        totals["input_schema"] += schema
        totals["output_schema"] += out
        totals["other"] += size - desc - schema - out
        rows.append({"name": tool.name, "bytes": size, "description": desc, "input_schema": schema})
    rows.sort(key=lambda r: (-r["bytes"], r["name"]))
    return {
        "modules": os.environ.get("MCP_UNIFI_MODULES_ENABLED", "<default>"),
        "tool_count": len(tools),
        "tools_with_output_schema": sum(1 for t in tools if t.outputSchema),
        "tools_list_bytes": len(wire.encode()),
        "totals": totals,
        "top": rows[:top],
    }


def _print_text(report: dict[str, Any]) -> None:
    t = report["totals"]
    print(f"modules: {report['modules']}")
    print(f"tools: {report['tool_count']}")
    print(f"tools with outputSchema: {report['tools_with_output_schema']}")
    print(f"tools/list bytes: {report['tools_list_bytes']:,}")
    print(
        f"  descriptions {t['description']:,}  input schemas {t['input_schema']:,}  "
        f"output schemas {t['output_schema']:,}  other (names, titles, annotations, meta, "
        f"JSON keys) {t['other']:,}"
    )
    print(f"\ntop {len(report['top'])} tools by bytes:")
    print(f"  {'tool':34} {'total':>7} {'desc':>7} {'schema':>7}")
    for r in report["top"]:
        print(f"  {r['name']:34} {r['bytes']:>7,} {r['description']:>7,} {r['input_schema']:>7,}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure the tools/list surface.")
    parser.add_argument("--modules", help="MCP_UNIFI_MODULES_ENABLED value (default: unset)")
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args()
    report = asyncio.run(_measure(args.modules, args.top))
    if args.json:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        _print_text(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
