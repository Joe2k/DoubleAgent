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
        for item in calls:
            result = await session.call_tool(item["name"], arguments=item["args"])
            if result.model_dump(by_alias=True).get("isError"):
                raise ValueError("MCP tool returned an error")


if __name__ == "__main__":
    asyncio.run(main())
