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

## 2026-12-04

Agents track (A1-A5: tools, pipeline, specialists, single agent, follow-ups), after the whole-branch review:

- Agents reach the sandbox through its real MCP server over mcp's in-memory transport (`sandbox_client`), no
  subprocess. Successful tool results come back wrapped in `<untrusted_data>`.
- `validate_findings` takes reports, not one report, and accepts a trace ref to any run of the same sample (run id
  starts with the sample's `sha256[:12]-`), so a verdict can cite a follow-up run the harness has no report for.
- Trace quotes are checked by searching for the escaped quote prefix. Search returns at most 50 lines, so a prefix
  that matches 50+ earlier lines drops a true finding. The fix is a by-line trace read in the sandbox: ask the sandbox
  track.
- Strands' Graph gives every node the original task, so the Graph task holds metadata only. Analysts (and the
  pipeline Log Reader) read their own prompts; the Investigator never sees a report, tool list or SKILL.md.
- Follow-up evidence must be cited by trace line: the in-graph evidence check, like the harness, checks report refs
  against the first report only. Bias left: the Investigator may still prefer first-run report refs, which are easier
  to cite.
- Follow-up cap: a request past the cap is refused like a failed run ("no follow-up runs left; give a verdict"),
  matching the single agent's tool. Asking again after the refusal stops the graph and raises `InvalidOutput`.
- Finding quotes are package text. The evidence step cuts each valid quote to 200 chars (a prefix still validates) and
  every Investigator gets its findings wrapped. Residual risk: a short injection line can still be quoted, inside the
  wrapper.
- Deferred: tools accept any `sample_id`, so an agent could read another sample.
- The Investigator no longer gets `sample_id` (no tools need it there). Eval: sample ids must be neutral anyway.
- Sandbox: `RealSandbox` must keep follow-up traces searchable after the verdict (the harness checks them), and keep
  `run_sample` error text to its own words (the Investigator sees it unwrapped).

## 2026-12-05 — Agents tests follow the fixtures (issue #35)

The agents tests read fake run ids from `sample.json` and find trace lines and report
items by content instead of hard-coding them, so they pass on both the hand-written fake
fixtures and the ones #24 re-records from real runs.

## 2026-12-06

Agents review fixes:

- Report citations: a list field (a process's `argv`) also matches as one space-joined string, so `node index.js`
  cites `processes[2]`. Before, only the compact JSON matched and correct findings were dropped.
- SKILL.md is found with `list_files` (shallowest copy) instead of assumed at the root; a skill without one logs a
  warning.
- The Graph helpers both architectures use (`OwnInputNode`, `text_result`, `analyst_findings`, quote cutting) moved
  from `specialists.py` to `agents/graph.py`.
- Kept: the private `mcp.client._memory` import. mcp 2.x has no public in-memory transport Strands accepts; the
  version is pinned and the tool tests would catch a breaking upgrade.
