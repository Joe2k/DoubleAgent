"""Pipeline architecture: sandbox report -> Log Reader (small) -> Investigator (large) -> Verdict."""

from strands.models import Model
from strands.multiagent import GraphBuilder
from strands.types.exceptions import StructuredOutputException

from doubleagent.agents.prompts import (
    INVESTIGATOR,
    LOG_READER,
    Findings,
    wrap_untrusted,
)
from doubleagent.agents.tools import sandbox_client, trace_tools
from doubleagent.runtime import InvalidOutput, Runtime
from doubleagent.sandbox.base import Sandbox
from doubleagent.schemas import BehaviorReport, Sample, Verdict


async def run_pipeline(
    sample: Sample,
    report: BehaviorReport,
    sandbox: Sandbox,
    runtime: Runtime,
    *,
    model: Model | None = None,
) -> Verdict:
    """Judge `sample`. Raises BudgetExhausted, TimeoutError, or InvalidOutput.

    `model` is a test hook (e.g. FakeModel) shared by both agents.
    """
    task = (
        f"Package: {sample.name} {sample.version} ({sample.ecosystem})\n"
        f"run_id: {report.run_id}\n"
        f"Behavior report:\n{wrap_untrusted(report.model_dump_json())}"
    )
    with sandbox_client(sandbox) as client:
        log_reader = runtime.agent(
            "log_reader",
            LOG_READER,
            model_size="small",
            tools=trace_tools(client),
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
        builder = GraphBuilder()
        builder.add_node(log_reader, "log_reader")
        builder.add_node(investigator, "investigator")
        builder.add_edge("log_reader", "investigator")
        builder.set_entry_point("log_reader")
        graph = builder.build()
        try:
            result = await runtime.run_with_limits(graph.invoke_async(task))
        except StructuredOutputException as e:
            raise InvalidOutput(str(e)) from e
    # Graph feeds the investigator the original task plus str(Log Reader result), which
    # is the Findings JSON because AgentResult.__str__ prefers structured output.
    node = result.results.get("investigator")
    verdicts = [
        r.structured_output
        for r in (node.get_agent_results() if node else [])
        if isinstance(r.structured_output, Verdict)
    ]
    if not verdicts:
        raise InvalidOutput("investigator produced no valid Verdict")
    return verdicts[0]
