"""Specialists architecture: sandbox report -> {Trace Analyst, Code Analyst} in parallel
-> evidence check -> Investigator -> Verdict.

Follow-ups (`run_with_followups`) reuse the graph; the Investigator returns an
InvestigatorDecision, and one with `followup_run` loops back:
investigator -> followup (runs the sample again) -> trace (a fresh Trace Analyst on the
new report) -> evidence -> investigator, at most `runtime.followup_run_limit` times.

Strands' Graph gives every node the original task plus str() of each upstream result,
so the task holds only package metadata and ids. Each analyst is an `OwnInputNode` that
ignores the Graph's input and reads its own prompt, which carries its untrusted input.
The Investigator gets the task plus the evidence node's output (valid findings and,
with follow-ups, the runs so far), never raw package text.
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from strands.agent.agent_result import AgentResult
from strands.hooks import AfterInvocationEvent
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
    INVESTIGATOR_WITH_FOLLOWUPS,
    TRACE_ANALYST,
    Findings,
    wrap_untrusted,
)
from doubleagent.agents.tools import sandbox_client, source_tools, trace_tools
from doubleagent.runtime import InvalidOutput, Runtime
from doubleagent.sandbox.base import Sandbox, SandboxError
from doubleagent.schemas import (
    BehaviorReport,
    Finding,
    InvestigatorDecision,
    RunParams,
    Sample,
    Verdict,
)

ANALYSTS = ("trace", "code")
# Graph node executions per round: trace, code, evidence, investigator in the first;
# followup, trace, evidence, investigator in each follow-up round.
NODES_PER_ROUND = 4
# Eval checks findings against the first report only, so a follow-up run's evidence
# must name its run.
FOLLOWUP_TRACE_NOTE = (
    "This is a follow-up run: cite its evidence by trace line ('<run_id>:<line>', "
    "found with search_trace), not by report field."
)


class OwnInputNode:
    """A Graph node (Strands `AgentBase`) that awaits `run()` and ignores the input the
    Graph builds for it. `result` keeps its last AgentResult until the evidence node
    takes it."""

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
    *,
    followups: bool = False,
) -> GraphBuilder:
    """The specialists graph, unbuilt. The evidence node's AgentResult.state holds
    `findings_total` and `findings_valid` (the analysts' findings before and after the
    evidence check, over all runs so far).

    With `followups` the Investigator returns an InvestigatorDecision, and a
    `followup` node loops back to the Trace Analyst (see the module docstring).
    """
    reports = [report]  # every run so far; the Trace Analyst reads the newest
    valid: list[Finding] = []  # valid findings of all runs so far
    total = 0
    requested: RunParams | None = None  # the Investigator's last follow-up request
    failed_run: str | None = None  # set when the last follow-up run raised

    trace_tool_list = trace_tools(client)

    def analyze_trace() -> Awaitable[AgentResult]:
        # A new agent per run, so each run's analysis starts a fresh conversation.
        agent = runtime.agent(
            "trace_analyst",
            TRACE_ANALYST,
            model_size="small",
            tools=trace_tool_list,
            structured_output_model=Findings,
            model=model,
        )
        latest = reports[-1]
        followup_note = "" if latest is report else f"\n{FOLLOWUP_TRACE_NOTE}"
        return agent.invoke_async(
            f"{metadata(sample, latest)}{followup_note}\n"
            f"Behavior report:\n{wrap_untrusted(latest.model_dump_json())}"
        )

    code_prompt = metadata(sample, report) + source_extras(sample, sandbox)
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
        INVESTIGATOR_WITH_FOLLOWUPS if followups else INVESTIGATOR,
        model_size="large",
        structured_output_model=InvestigatorDecision if followups else Verdict,
        model=model,
    )
    analysts = {
        "trace": OwnInputNode(analyze_trace),
        "code": OwnInputNode(lambda: code_agent.invoke_async(code_prompt)),
    }

    def investigator_input() -> str:
        runs = "\n".join(f"- {r.run_id}: {r.params.model_dump_json()}" for r in reports)
        failed = f"\nFollow-up run {failed_run}" if failed_run else ""
        left = runtime.followup_run_limit - runtime.usage().followup_runs
        return (
            f"Runs so far:\n{runs}{failed}\nFollow-up runs left: {left}\n"
            f"Valid findings of all runs:\n{Findings(findings=valid).model_dump_json()}"
        )

    async def check_evidence() -> AgentResult:
        nonlocal total
        ran = [node for node in analysts.values() if node.result]
        found = [f for node in ran for f in _findings(node)]
        for node in ran:
            node.result = None  # checked; a follow-up round adds only its new run
        total += len(found)
        valid.extend(validate_findings(found, sandbox, reports)[0])
        valid.sort(key=lambda f: (f.ref_kind, f.ref, f.quote, f.claim))  # replay order
        return AgentResult(
            stop_reason="end_turn",
            message={
                "role": "assistant",
                "content": [{"text": investigator_input()}] if followups else [],
            },
            metrics=EventLoopMetrics(),
            state={"findings_total": total, "findings_valid": len(valid)},
            # str() of this result is the Investigator's input: the Findings JSON, or
            # with follow-ups the message text.
            structured_output=None if followups else Findings(findings=valid),
        )

    def keep_request(event: AfterInvocationEvent) -> None:
        nonlocal requested
        output = event.result.structured_output if event.result else None
        is_decision = isinstance(output, InvestigatorDecision)
        requested = output.followup_run if is_decision else None

    async def run_followup() -> AgentResult:
        nonlocal failed_run
        if requested is None:  # never: the edge into this node checks it
            raise InvalidOutput("follow-up node ran without a request")
        if runtime.usage().followup_runs >= runtime.followup_run_limit:
            raise InvalidOutput("investigator asked for a follow-up run with none left")
        runtime.reserve_followup_run()
        try:
            run = await asyncio.to_thread(sandbox.run_sample, sample.id, requested)
            reports.append(run)
            failed_run = None
        except SandboxError as e:  # the run still counts
            failed_run = f"{requested.model_dump_json()} failed: {e}"
        return AgentResult(
            stop_reason="end_turn",
            message={"role": "assistant", "content": []},
            metrics=EventLoopMetrics(),
            state={},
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
    if followups:
        investigator.add_hook(keep_request, AfterInvocationEvent)
        builder.add_node(OwnInputNode(run_followup), "followup")
        builder.add_edge("investigator", "followup", lambda _: requested is not None)
        builder.add_edge("followup", "trace", lambda _: failed_run is None)
        builder.add_edge("followup", "evidence", lambda _: failed_run is not None)
        # Fresh Investigator conversation per round: its input repeats all findings.
        builder.reset_on_revisit(True)
        # Safety net; run_followup enforces the limit. +1 lets it refuse a request.
        rounds = runtime.followup_run_limit + 1
        builder.set_max_node_executions(NODES_PER_ROUND * rounds + 1)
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
    output = await _investigate(sample, report, sandbox, runtime, model, False)
    if not isinstance(output, Verdict):
        raise InvalidOutput("investigator produced no valid Verdict")
    return output


async def run_with_followups(
    sample: Sample,
    report: BehaviorReport,
    sandbox: Sandbox,
    runtime: Runtime,
    *,
    model: Model | None = None,
) -> Verdict:
    """Judge `sample`, letting the Investigator order up to
    `runtime.followup_run_limit` follow-up runs. Same errors as `run_specialists`;
    a follow-up request past the limit raises InvalidOutput.
    """
    output = await _investigate(sample, report, sandbox, runtime, model, True)
    verdict = output.verdict if isinstance(output, InvestigatorDecision) else None
    if verdict is None:
        raise InvalidOutput("investigator produced no valid Verdict")
    return verdict


async def _investigate(
    sample: Sample,
    report: BehaviorReport,
    sandbox: Sandbox,
    runtime: Runtime,
    model: Model | None,
    followups: bool,
) -> object:
    """The Investigator's last structured output, or None."""
    with sandbox_client(sandbox) as client:
        graph = build_specialists(
            sample, report, sandbox, runtime, client, model, followups=followups
        ).build()
        try:
            result = await runtime.run_with_limits(
                graph.invoke_async(metadata(sample, report))
            )
        except StructuredOutputException as e:
            raise InvalidOutput(str(e)) from e
    node = result.results.get("investigator")
    outputs = [r.structured_output for r in (node.get_agent_results() if node else [])]
    return outputs[0] if outputs else None
