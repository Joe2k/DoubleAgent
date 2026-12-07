import sys

from mcp.server.fastmcp import FastMCP  # ty: ignore[missing-module-member]

server = FastMCP("fixture")


@server.tool()
def a_fail() -> str:
    raise ValueError("fixture tool failure")


@server.tool()
def b_ok() -> str:
    print("MCP_SECOND_OK", file=sys.stderr)
    return "ok"


if __name__ == "__main__":
    server.run(transport="stdio")
