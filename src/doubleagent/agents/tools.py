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
LAST_TOOL_TURN_NOTE = "[That was your last turn with tools. Give your answer now.]"
TOOL_TURNS_USED_UP = "No tool turns left: call no more tools, give your answer now."


def sandbox_client(sandbox: Sandbox) -> MCPClient:
    """A Strands MCP client for `make_server(sandbox)` over in-memory streams.

    mcp's own in-memory transport (what `mcp.client.Client(server)` uses) runs the server
    as a task next to the client session, so no subprocess is needed.
    """
    # Strands' MCPTransport annotation predates mcp 2.x stream types; works at runtime.
    return MCPClient(lambda: InMemoryTransport(make_server(sandbox)))  # ty: ignore[invalid-argument-type]


def _server_tools(
    client: MCPClient, names: list[str], turn_limit: int | None = None
) -> list[MCPAgentTool]:
    listed = client.list_tools_sync(tool_filters={"allowed": list(names)})
    return [UntrustedResultTool(t.mcp_tool, client, turn_limit) for t in listed]


def trace_tools(client: MCPClient, turn_limit: int | None = None) -> list[MCPAgentTool]:
    return _server_tools(client, ["search_trace"], turn_limit)


def source_tools(
    client: MCPClient, turn_limit: int | None = None
) -> list[MCPAgentTool]:
    return _server_tools(
        client, ["list_files", "read_file", "search_source"], turn_limit
    )


def _model_calls(agent: Any) -> int:
    """Model calls so far in the agent's current invocation."""
    metrics = getattr(agent, "event_loop_metrics", None)
    invocation = metrics.latest_agent_invocation if metrics else None
    return len(invocation.cycles) if invocation else 0


def followup_run_tool(
    client: MCPClient, runtime: Runtime, turn_limit: int | None = None
) -> MCPAgentTool:
    """The server's `run_sample`, counted against `runtime.followup_run_limit`."""
    [run_sample] = _server_tools(client, ["run_sample"])
    return FollowupRunTool(run_sample.mcp_tool, client, runtime, turn_limit)


class UntrustedResultTool(MCPAgentTool):
    """An MCP tool whose successful text results are wrapped as untrusted data.

    Error results are left as is: they are the sandbox's own messages (a refused path
    or pattern, a missing run), not package output.

    With `turn_limit`, tool calls run in the agent's first `turn_limit` model calls of
    an invocation; the last of those results says so, and later calls are refused, so
    the agent answers instead of spending the verdict's shared request budget.
    """

    def __init__(
        self, mcp_tool: Tool, client: MCPClient, turn_limit: int | None = None
    ) -> None:
        super().__init__(mcp_tool, client)
        self.turn_limit = turn_limit

    async def stream(
        self, tool_use: ToolUse, invocation_state: dict[str, Any], **kwargs: Any
    ) -> ToolGenerator:
        turn = _model_calls(invocation_state.get("agent"))
        if self.turn_limit is not None and turn > self.turn_limit:
            yield _error_result(tool_use, TOOL_TURNS_USED_UP)
            return
        async for event in super().stream(tool_use, invocation_state, **kwargs):
            if isinstance(event, ToolResultEvent):
                result = event.tool_result
                if result["status"] == "success":
                    for block in result["content"]:
                        if "text" in block:
                            block["text"] = wrap_untrusted(block["text"])
                if turn == self.turn_limit:
                    result["content"].append({"text": LAST_TOOL_TURN_NOTE})
            yield event


def _error_result(tool_use: ToolUse, text: str) -> ToolResultEvent:
    return ToolResultEvent(
        {
            "toolUseId": tool_use["toolUseId"],
            "status": "error",
            "content": [{"text": text}],
        }
    )


class FollowupRunTool(UntrustedResultTool):
    """`run_sample` that claims a follow-up run before each call.

    At the limit it returns an error result instead of calling
    `reserve_followup_run`, which would end the whole verdict.
    """

    def __init__(
        self,
        mcp_tool: Tool,
        client: MCPClient,
        runtime: Runtime,
        turn_limit: int | None = None,
    ) -> None:
        super().__init__(mcp_tool, client, turn_limit)
        self.runtime = runtime

    async def stream(
        self, tool_use: ToolUse, invocation_state: dict[str, Any], **kwargs: Any
    ) -> ToolGenerator:
        if self.runtime.usage().followup_runs >= self.runtime.followup_run_limit:
            yield _error_result(tool_use, FOLLOWUP_LIMIT_MESSAGE)
            return
        turn = _model_calls(invocation_state.get("agent"))
        if self.turn_limit is not None and turn > self.turn_limit:
            yield _error_result(tool_use, TOOL_TURNS_USED_UP)  # before claiming a run
            return
        self.runtime.reserve_followup_run()
        async for event in super().stream(tool_use, invocation_state, **kwargs):
            yield event
