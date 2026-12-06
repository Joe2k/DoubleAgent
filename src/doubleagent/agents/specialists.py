"""Specialists architecture: sandbox report -> {Trace Analyst, Code Analyst} in parallel
-> evidence check -> Investigator -> Verdict.

Follow-ups (`run_with_followups`) reuse the graph; the Investigator returns an
InvestigatorDecision, and one with `followup_run` loops back:
investigator -> followup (runs the sample again) -> trace (a fresh Trace Analyst on the
new report) -> evidence -> investigator, at most `runtime.followup_run_limit` times.

Strands' Graph gives every node the original task plus str() of each upstream result,
so the task holds only package metadata and the run id (no sample id: it may name the
label). Each analyst is an `OwnInputNode` that ignores the Graph's input and reads its
own prompt, which carries its untrusted input. The Investigator gets the task plus the
evidence node's output: the valid findings, quotes cut to `MAX_QUOTE_CHARS` and wrapped
as untrusted data, and with follow-ups the runs so far; never raw package text.

A follow-up request with no runs left is refused like a failed run: the Investigator
is told and asked again. Asking once more stops the graph (`set_max_node_executions`).
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from pydantic import BaseModel
from strands.agent.agent_result import AgentResult
from strands.hooks import AfterInvocationEvent
from strands.models import Model
from strands.multiagent import GraphBuilder, Status
from strands.multiagent.graph import GraphState
from strands.telemetry import EventLoopMetrics
from strands.tools.mcp import MCPClient
from strands.types.content import ContentBlock
from strands.types.exceptions import StructuredOutputException

from doubleagent.agents.evidence import validate_findings
from doubleagent.agents.prompts import (
    CODE_ANALYST,
    INVESTIGATOR,
    INVESTIGATOR_WITH_FOLLOWUPS,
    TRACE_ANALYST,
    Findings,
    sample_metadata_text,
    source_prompt_extra,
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
# followup, trace, evidence, investigator in each follow-up round; followup, evidence,
# investigator when a request is refused.
NODES_PER_ROUND = 4
NODES_PER_REFUSED_ROUND = 3
# Quotes are package text; the Investigator sees at most this much of each. A prefix of
# a valid quote is still valid.
MAX_QUOTE_CHARS = 200
# Eval checks findings against the first report only, so a follow-up run's evidence
# must name its run.
FOLLOWUP_TRACE_NOTE = (
    "This is a follow-up run: cite its evidence by trace line ('<run_id>:<line>', "
    "found with search_trace), not by report field."
)
FOLLOWUP_REFUSED_MESSAGE = "no follow-up runs left; give a verdict"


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


def text_result(text: str) -> AgentResult:
    """An AgentResult whose str() (what the Graph passes downstream) is `text`."""
    content: list[ContentBlock] = [{"text": text}] if text else []
    return AgentResult(
        stop_reason="end_turn",
        message={"role": "assistant", "content": content},
        metrics=EventLoopMetrics(),
        state={},
    )


def analyst_findings(result: AgentResult | None) -> list[Finding]:
    output = result.structured_output if result else None
    if not isinstance(output, Findings):
        raise InvalidOutput("analyst produced no valid Findings")
    return output.findings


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
    """The specialists graph, unbuilt.

    With `followups` the Investigator returns an InvestigatorDecision, and a
    `followup` node loops back to the Trace Analyst (see the module docstring).
    """
    reports = [report]  # every run so far; the Trace Analyst reads the newest
    valid: list[Finding] = []  # valid findings of all runs so far
    requested: RunParams | None = None  # the Investigator's last follow-up request
    # Set when the last follow-up request did not produce a run (it failed or was refused).
    failed_run_message: str | None = None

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
            f"{sample_metadata_text(sample, latest, include_sample_id=True)}"
            f"{followup_note}\n"
            f"Behavior report:\n{wrap_untrusted(latest.model_dump_json())}"
        )

    code_prompt = sample_metadata_text(
        sample, report, include_sample_id=True
    ) + source_prompt_extra(sample, sandbox)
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
        found = wrap_untrusted(Findings(findings=valid).model_dump_json())
        if not followups:
            return f"Valid findings:\n{found}"
        runs = "\n".join(f"- {r.run_id}: {r.params.model_dump_json()}" for r in reports)
        failed = f"\n{failed_run_message}" if failed_run_message else ""
        left = runtime.followup_run_limit - runtime.usage().followup_runs
        return (
            f"Runs so far:\n{runs}{failed}\nFollow-up runs left: {left}\n"
            f"Valid findings of all runs:\n{found}"
        )

    async def check_evidence() -> AgentResult:
        ran = [node for node in analysts.values() if node.result]
        found = [f for node in ran for f in analyst_findings(node.result)]
        for node in ran:
            node.result = None  # checked; a follow-up round adds only its new run
        # The first report only, as eval checks it: a follow-up run's evidence must be
        # cited by trace line, which validates via the sample's run-id prefix.
        checked, _ = await asyncio.to_thread(
            validate_findings, found, sandbox, [report]
        )
        valid.extend(
            f.model_copy(update={"quote": f.quote[:MAX_QUOTE_CHARS]}) for f in checked
        )
        valid.sort(key=lambda f: (f.ref_kind, f.ref, f.quote, f.claim))  # replay order
        return text_result(investigator_input())

    def remember_followup_request(event: AfterInvocationEvent) -> None:
        nonlocal requested
        output = event.result.structured_output if event.result else None
        is_decision = isinstance(output, InvestigatorDecision)
        requested = output.followup_run if is_decision else None

    async def run_followup() -> AgentResult:
        nonlocal failed_run_message
        if requested is None:  # never: the edge into this node checks it
            raise InvalidOutput("follow-up node ran without a request")
        if runtime.usage().followup_runs >= runtime.followup_run_limit:
            # Refused like a failed run, as the single agent's tool refuses it.
            failed_run_message = FOLLOWUP_REFUSED_MESSAGE
            return text_result("")
        runtime.reserve_followup_run()
        try:
            # ponytail: a deadline cancel leaves this worker thread running; the real
            # sandbox's host-side kill must stop the run.
            run = await asyncio.to_thread(sandbox.run_sample, sample.id, requested)
            reports.append(run)
            failed_run_message = None
        except SandboxError as e:  # the run still counts
            error = str(e).replace(sample.id, "<sample>")  # the id may name the label
            failed_run_message = (
                f"Follow-up run {requested.model_dump_json()} failed: {error}"
            )
        return text_result("")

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
        investigator.add_hook(remember_followup_request, AfterInvocationEvent)
        builder.add_node(OwnInputNode(run_followup), "followup")
        builder.add_edge("investigator", "followup", lambda _: requested is not None)
        builder.add_edge("followup", "trace", lambda _: failed_run_message is None)
        builder.add_edge(
            "followup", "evidence", lambda _: failed_run_message is not None
        )
        # Fresh Investigator conversation per round: its input repeats all findings.
        builder.reset_on_revisit(True)
        # run_followup enforces the run limit and refuses one request past it; this
        # stops the graph if the Investigator asks again after the refusal.
        rounds = runtime.followup_run_limit + 1
        builder.set_max_node_executions(
            NODES_PER_ROUND * rounds + NODES_PER_REFUSED_ROUND
        )
    return builder


def _analysts_completed(state: GraphState) -> bool:
    return all(
        name in state.results and state.results[name].status == Status.COMPLETED
        for name in ANALYSTS
    )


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
    asking again after a request past the limit was refused raises InvalidOutput.
    """
    output = await _investigate(sample, report, sandbox, runtime, model, True)
    if not isinstance(output, InvestigatorDecision):
        raise InvalidOutput("investigator produced no valid Verdict")
    if output.verdict is None:
        raise InvalidOutput("investigator asked for a follow-up run with none left")
    return output.verdict


async def _investigate(
    sample: Sample,
    report: BehaviorReport,
    sandbox: Sandbox,
    runtime: Runtime,
    model: Model | None,
    followups: bool,
) -> BaseModel | None:
    """The Investigator's last structured output, or None."""
    with sandbox_client(sandbox) as client:
        graph = build_specialists(
            sample, report, sandbox, runtime, client, model, followups=followups
        ).build()
        try:
            result = await runtime.run_with_limits(
                graph.invoke_async(sample_metadata_text(sample, report))
            )
        except StructuredOutputException as e:
            raise InvalidOutput(str(e)) from e
    node = result.results.get("investigator")
    outputs = [r.structured_output for r in (node.get_agent_results() if node else [])]
    return outputs[0] if outputs else None
