"""Specialists architecture: sandbox report -> {Trace Analyst, Code Analyst} in parallel
-> evidence check -> Investigator -> Verdict.

Strands' Graph gives every node the original task plus str() of each upstream result,
so the task holds only package metadata and ids. Each analyst is an `OwnInputNode` that
ignores the Graph's input and reads its own prompt, which carries its untrusted input.
The Investigator gets the task plus the evidence node's valid findings, never raw
package text.
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from strands.agent.agent_result import AgentResult
from strands.models import Model
from strands.multiagent import GraphBuilder, Status
from strands.multiagent.graph import GraphState
from strands.telemetry import EventLoopMetrics
from strands.tools.mcp import MCPClient
from strands.types.exceptions import StructuredOutputException

from doubleagent.agents.evidence import validate_findings
from doubleagent.agents.prompts import (
    CODE_ANALYST,
    INVESTIGATOR,
    TRACE_ANALYST,
    Findings,
    wrap_untrusted,
)
from doubleagent.agents.tools import sandbox_client, source_tools, trace_tools
from doubleagent.runtime import InvalidOutput, Runtime
from doubleagent.sandbox.base import Sandbox
from doubleagent.schemas import BehaviorReport, Finding, Sample, Verdict

ANALYSTS = ("trace", "code")


class OwnInputNode:
    """A Graph node (Strands `AgentBase`) that awaits `run()` and ignores the input the
    Graph builds for it. `result` keeps its last AgentResult."""

    def __init__(self, run: Callable[[], Awaitable[AgentResult]]) -> None:
        self.run = run
        self.result: AgentResult | None = None

    async def invoke_async(self, prompt: Any = None, **kwargs: Any) -> AgentResult:
        self.result = await self.run()
        return self.result

    def __call__(self, prompt: Any = None, **kwargs: Any) -> AgentResult:
        return asyncio.run(self.invoke_async())

    async def stream_async(
        self, prompt: Any = None, **kwargs: Any
    ) -> AsyncIterator[dict[str, AgentResult]]:
        yield {"result": await self.invoke_async()}


def metadata(sample: Sample, report: BehaviorReport) -> str:
    # Registry names and versions are short and charset-restricted, so they go in as
    # plain metadata: the Investigator's input must hold no untrusted block.
    return (
        f"Package: {sample.name} {sample.version} ({sample.ecosystem})\n"
        f"sample_id: {sample.id}\n"
        f"run_id: {report.run_id}"
    )


def source_extras(sample: Sample, sandbox: Sandbox) -> str:
    """Wrapped MCP tools/list output or SKILL.md for prompts; empty for packages."""
    if sample.ecosystem == "mcp":
        tool_list = wrap_untrusted(sandbox.mcp_tool_list(sample.id))
        return f"\nMCP tools/list output:\n{tool_list}"
    if sample.ecosystem == "skill":
        skill_md = wrap_untrusted(sandbox.read_file(sample.id, "SKILL.md"))
        return f"\nSKILL.md:\n{skill_md}"
    return ""


def build_specialists(
    sample: Sample,
    report: BehaviorReport,
    sandbox: Sandbox,
    runtime: Runtime,
    client: MCPClient,
    model: Model | None,
) -> GraphBuilder:
    """The specialists graph, unbuilt. The evidence node's AgentResult.state holds
    `findings_total` and `findings_valid` (the analysts' findings before and after the
    evidence check)."""
    trace_prompt = (
        f"{metadata(sample, report)}\n"
        f"Behavior report:\n{wrap_untrusted(report.model_dump_json())}"
    )
    code_prompt = metadata(sample, report) + source_extras(sample, sandbox)

    trace_agent = runtime.agent(
        "trace_analyst",
        TRACE_ANALYST,
        model_size="small",
        tools=trace_tools(client),
        structured_output_model=Findings,
        model=model,
    )
    code_agent = runtime.agent(
        "code_analyst",
        CODE_ANALYST,
        model_size="small",
        tools=source_tools(client),
        structured_output_model=Findings,
        model=model,
    )
    investigator = runtime.agent(
        "investigator",
        INVESTIGATOR,
        model_size="large",
        structured_output_model=Verdict,
        model=model,
    )
    analysts = {
        "trace": OwnInputNode(lambda: trace_agent.invoke_async(trace_prompt)),
        "code": OwnInputNode(lambda: code_agent.invoke_async(code_prompt)),
    }

    async def check_evidence() -> AgentResult:
        found = [f for node in analysts.values() for f in _findings(node)]
        valid, _ = validate_findings(found, sandbox, [report])
        valid.sort(key=lambda f: (f.ref_kind, f.ref, f.quote, f.claim))  # replay order
        return AgentResult(
            stop_reason="end_turn",
            message={"role": "assistant", "content": []},
            metrics=EventLoopMetrics(),
            state={"findings_total": len(found), "findings_valid": len(valid)},
            # str() of this result, the Findings JSON, is the Investigator's input.
            structured_output=Findings(findings=valid),
        )

    builder = GraphBuilder()
    for name, node in analysts.items():
        builder.add_node(node, name)
        builder.set_entry_point(name)
    builder.add_node(OwnInputNode(check_evidence), "evidence")
    builder.add_node(investigator, "investigator")
    for name in ANALYSTS:
        # Strands joins incoming edges with OR; wait for both analysts.
        builder.add_edge(name, "evidence", condition=_analysts_completed)
    builder.add_edge("evidence", "investigator")
    return builder


def _analysts_completed(state: GraphState) -> bool:
    return all(
        name in state.results and state.results[name].status == Status.COMPLETED
        for name in ANALYSTS
    )


def _findings(node: OwnInputNode) -> list[Finding]:
    output = node.result.structured_output if node.result else None
    if not isinstance(output, Findings):
        raise InvalidOutput("analyst produced no valid Findings")
    return output.findings


async def run_specialists(
    sample: Sample,
    report: BehaviorReport,
    sandbox: Sandbox,
    runtime: Runtime,
    *,
    model: Model | None = None,
) -> Verdict:
    """Judge `sample`. Raises BudgetExhausted, TimeoutError, or InvalidOutput.

    `model` is a test hook (e.g. FakeModel) shared by all agents.
    """
    with sandbox_client(sandbox) as client:
        graph = build_specialists(
            sample, report, sandbox, runtime, client, model
        ).build()
        try:
            result = await runtime.run_with_limits(
                graph.invoke_async(metadata(sample, report))
            )
        except StructuredOutputException as e:
            raise InvalidOutput(str(e)) from e
    node = result.results.get("investigator")
    verdicts = [
        r.structured_output
        for r in (node.get_agent_results() if node else [])
        if isinstance(r.structured_output, Verdict)
    ]
    if not verdicts:
        raise InvalidOutput("investigator produced no valid Verdict")
    return verdicts[0]
