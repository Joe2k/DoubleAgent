"""Strands tools that reach the sandbox through its real MCP server, in process.

    with sandbox_client(sandbox) as client:
        agent = runtime.agent(..., tools=trace_tools(client) + source_tools(client))

Tools are only usable while the client is open. Successful results come back inside
`wrap_untrusted`, since every trace line, source line and report the sandbox returns
can hold text written by the package under test.
"""

from typing import Any

from mcp.client._memory import InMemoryTransport
from mcp.types import Tool
from strands.tools.mcp import MCPAgentTool, MCPClient
from strands.types._events import ToolResultEvent
from strands.types.tools import ToolGenerator, ToolUse

from doubleagent.agents.prompts import wrap_untrusted
from doubleagent.runtime import Runtime
from doubleagent.sandbox.base import Sandbox
from doubleagent.sandbox.server import make_server

FOLLOWUP_LIMIT_MESSAGE = "follow-up run limit reached"


def sandbox_client(sandbox: Sandbox) -> MCPClient:
    """A Strands MCP client for `make_server(sandbox)` over in-memory streams.

    mcp's own in-memory transport (what `mcp.client.Client(server)` uses) runs the server
    as a task next to the client session, so no subprocess is needed.
    """
    # Strands' MCPTransport annotation predates mcp 2.x stream types; works at runtime.
    return MCPClient(lambda: InMemoryTransport(make_server(sandbox)))  # ty: ignore[invalid-argument-type]


def _server_tools(client: MCPClient, names: list[str]) -> list[MCPAgentTool]:
    listed = client.list_tools_sync(tool_filters={"allowed": list(names)})
    return [UntrustedResultTool(t.mcp_tool, client) for t in listed]


def trace_tools(client: MCPClient) -> list[MCPAgentTool]:
    return _server_tools(client, ["search_trace"])


def source_tools(client: MCPClient) -> list[MCPAgentTool]:
    return _server_tools(client, ["list_files", "read_file", "search_source"])


def followup_run_tool(client: MCPClient, runtime: Runtime) -> MCPAgentTool:
    """The server's `run_sample`, counted against `runtime.followup_run_limit`."""
    [run_sample] = _server_tools(client, ["run_sample"])
    return FollowupRunTool(run_sample.mcp_tool, client, runtime)


class UntrustedResultTool(MCPAgentTool):
    """An MCP tool whose successful text results are wrapped as untrusted data.

    Error results are left as is: they are the sandbox's own messages (a refused path
    or pattern, a missing run), not package output.
    """

    async def stream(
        self, tool_use: ToolUse, invocation_state: dict[str, Any], **kwargs: Any
    ) -> ToolGenerator:
        async for event in super().stream(tool_use, invocation_state, **kwargs):
            if isinstance(event, ToolResultEvent):
                result = event.tool_result
                if result["status"] == "success":
                    for block in result["content"]:
                        if "text" in block:
                            block["text"] = wrap_untrusted(block["text"])
            yield event


class FollowupRunTool(UntrustedResultTool):
    """`run_sample` that claims a follow-up run before each call.

    At the limit it returns an error result instead of calling
    `reserve_followup_run`, which would end the whole verdict.
    """

    def __init__(self, mcp_tool: Tool, client: MCPClient, runtime: Runtime) -> None:
        super().__init__(mcp_tool, client)
        self.runtime = runtime

    async def stream(
        self, tool_use: ToolUse, invocation_state: dict[str, Any], **kwargs: Any
    ) -> ToolGenerator:
        if self.runtime.usage().followup_runs >= self.runtime.followup_run_limit:
            yield ToolResultEvent(
                {
                    "toolUseId": tool_use["toolUseId"],
                    "status": "error",
                    "content": [{"text": FOLLOWUP_LIMIT_MESSAGE}],
                }
            )
            return
        self.runtime.reserve_followup_run()
        async for event in super().stream(tool_use, invocation_state, **kwargs):
            yield event
