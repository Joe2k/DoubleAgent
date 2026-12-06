# DEVLOG

Dated notes on decisions, results and dead ends. Newest last.

## 2026-11-28

Scaffolded the repo: uv project, `check.sh`, vendored `lib/llm-compat`, package skeleton and shared contracts in
`schemas.py`.

T3: `Sandbox` protocol, `FakeSandbox` and the sandbox MCP server (`doubleagent sandbox serve --fixtures DIR`). The
installed `mcp` is 2.x, where `FastMCP` became `mcp.server.mcpserver.MCPServer`; the server uses that.
`sandbox/base.py` holds the protocol, limits and the `SandboxError` family; `sandbox/text.py` holds the shared output
formatting (`read_lines`, `format_lines`, `search_files`, `safe_join`, `escape_head`/`escape_tail`) so `RealSandbox`
produces identical text. Search patterns run on the `regex` package with a 2 s budget (stdlib `re` has no timeout).
Fixtures for `npm/npm-stealer`, `npm/npm-benign` and `mcp/mcp-bcc` are under `tests/fixtures/fake/`.

Naming pass (binding rulings): MCP tools are `run_sample`, `search_trace`, `list_files`, `read_file`,
`search_source`; schema renames `McpToolCall`/`RunParams.mcp_call`, `Sample.dataset`, `Sample.mcp_command`,
`BehaviorReport.trace_lines`, `Finding.ref_kind`, `Attempt.followup_runs`, `Attempt.llm_log_file`; arm labels
`pipeline`, `specialists`, `followups`, `single_agent`, `rules_only`, `guarddog`. Glossary added to `CLAUDE.md`.
