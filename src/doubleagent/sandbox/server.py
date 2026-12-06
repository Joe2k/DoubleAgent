"""MCP server exposing a `Sandbox` to agents as five tools.

Uses mcp 2.x's `MCPServer`, the successor of v1's `FastMCP` (same decorator API).
List results go over the wire as one newline-joined text block.
"""

from collections.abc import Callable

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from doubleagent.sandbox.base import (
    MAX_PATTERN_CHARS,
    MAX_READ_LINES,
    MAX_SEARCH_RESULTS,
    Sandbox,
    SandboxError,
)
from doubleagent.schemas import BehaviorReport, RunParams

DEFAULT_PARAMS = RunParams()


def _as_tool_error[T](fn: Callable[[], T]) -> T:
    """Turn a `SandboxError` into a tool error the agent can read.

    MCPServer hides the text of any other exception, which is what we want for bugs.
    """
    try:
        return fn()
    except SandboxError as e:
        raise ToolError(e.args[0] if e.args else type(e).__name__) from e


def _lines_or(lines: list[str], empty: str) -> str:
    return "\n".join(lines) or empty


def make_server(sandbox: Sandbox) -> MCPServer:
    server = MCPServer("doubleagent-sandbox")

    @server.tool(
        description="Run the sample once in the network-less sandbox and return its "
        "behavior report. params: phases (install/import/execute), clock_offset_days, "
        "env_set / env_unset (environment changes) and an optional mcp_call (MCP tool "
        "call to make). Omit params for the default run. env_set / env_unset may not "
        "change PATH, HOME, NODE_OPTIONS, NODE_PATH or keys starting with LD_, "
        "FAKETIME, DA_, NPM_CONFIG_, PIP_ or PYTHON, and may not set a canary key."
    )
    def run_sample(
        sample_id: str, params: RunParams = DEFAULT_PARAMS
    ) -> BehaviorReport:
        return _as_tool_error(lambda: sandbox.run_sample(sample_id, params))

    @server.tool(
        description="Regex-search a run's raw strace output (run_id comes from a "
        f"run_sample report); pattern at most {MAX_PATTERN_CHARS} chars; returns up "
        f"to {MAX_SEARCH_RESULTS} '<run_id>:<line>: <text>' lines."
    )
    def search_trace(run_id: str, pattern: str) -> str:
        return _lines_or(
            _as_tool_error(lambda: sandbox.search_trace(run_id, pattern)), "no matches"
        )

    @server.tool(
        description="List the sample's source files, one path per line, "
        "relative to its source root."
    )
    def list_files(sample_id: str) -> str:
        return _lines_or(
            _as_tool_error(lambda: sandbox.list_files(sample_id)), "no files"
        )

    @server.tool(
        description="Read lines start..end (1-indexed, inclusive, at most "
        f"{MAX_READ_LINES}) of a source file as '<n>: <text>'; a final "
        "'[truncated: file has N lines]' means the file goes on. A line ending in "
        "'[cut: line has N chars]' shows only its start."
    )
    def read_file(
        sample_id: str, path: str, start: int = 1, end: int = MAX_READ_LINES
    ) -> str:
        return _as_tool_error(lambda: sandbox.read_file(sample_id, path, start, end))

    @server.tool(
        description="Regex-search the sample's source files; pattern at most "
        f"{MAX_PATTERN_CHARS} chars; returns up to {MAX_SEARCH_RESULTS} "
        "'<relpath>:<line>: <text>' lines. A line ending in '[cut: line has N chars]' "
        "shows only its start; '[skipped: <relpath> ...]' means that file is too big "
        "to search."
    )
    def search_source(sample_id: str, pattern: str) -> str:
        return _lines_or(
            _as_tool_error(lambda: sandbox.search_source(sample_id, pattern)),
            "no matches",
        )

    return server
