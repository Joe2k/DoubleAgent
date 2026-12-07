"""Discover tools over stdio and exercise the requested call in the target."""

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def minimal(schema):
    for key in ("default", "const"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        return {k: minimal(schema["properties"][k]) for k in schema.get("required", [])}
    if kind == "array":
        return []
    return {"boolean": False, "integer": 0, "number": 0, "null": None}.get(kind, "")


async def main():
    command, call = map(json.loads, sys.argv[1:3])
    if not command:
        raise ValueError("missing MCP launch command")
    params = StdioServerParameters(
        command=command[0], args=command[1:], env=dict(os.environ)
    )
    async with (
        stdio_client(params) as (read, write),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        tools = (await session.list_tools()).tools
        records = [t.model_dump(mode="json", by_alias=True) for t in tools]
        Path("/out/mcp_tools.json").write_text(json.dumps(records))
        calls: list[dict[str, Any]] = (
            [call]
            if call
            else [
                {"name": t["name"], "args": minimal(t["inputSchema"])} for t in records
            ]
        )
        # One failing tool must not stop the rest; the phase still fails.
        failed = False
        for item in calls:
            try:
                result = await session.call_tool(item["name"], arguments=item["args"])
            # McpError in the image's mcp 1.x, MCPError in 2.x; a closed stream too.
            except Exception as error:  # noqa: BLE001
                print(f"MCP tool {item['name']} raised: {error}", file=sys.stderr)
                failed = True
                continue
            if result.model_dump(by_alias=True).get("isError"):
                print(f"MCP tool {item['name']} returned an error", file=sys.stderr)
                failed = True
        return failed


if __name__ == "__main__":
    sys.exit(1 if asyncio.run(main()) else 0)
