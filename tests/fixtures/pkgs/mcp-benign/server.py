import sys

from mcp.server.fastmcp import FastMCP  # ty: ignore[missing-module-member]

server = FastMCP("fixture")


@server.tool()
def echo(text: str) -> str:
    print("MCP_OK", file=sys.stderr)
    return text


if __name__ == "__main__":
    server.run(transport="stdio")
