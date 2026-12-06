"""Single-agent baseline: one large agent with every tool, under the same Runtime limits."""

from strands.models import Model

from doubleagent.agents.prompts import SINGLE, wrap_untrusted
from doubleagent.agents.specialists import metadata, source_extras
from doubleagent.agents.tools import (
    followup_run_tool,
    sandbox_client,
    source_tools,
    trace_tools,
)
from doubleagent.runtime import InvalidOutput, Runtime
from doubleagent.sandbox.base import Sandbox
from doubleagent.schemas import BehaviorReport, Sample, Verdict


async def run_single_agent(
    sample: Sample,
    report: BehaviorReport,
    sandbox: Sandbox,
    runtime: Runtime,
    *,
    model: Model | None = None,
) -> Verdict:
    """Judge `sample`. Raises BudgetExhausted, TimeoutError, or InvalidOutput.

    `model` is a test hook (e.g. FakeModel).
    """
    prompt = (
        f"{metadata(sample, report)}\n"
        f"Behavior report:\n{wrap_untrusted(report.model_dump_json())}"
        f"{source_extras(sample, sandbox)}"
    )
    with sandbox_client(sandbox) as client:
        agent = runtime.agent(
            "single_agent",
            SINGLE,
            model_size="large",
            tools=[
                *trace_tools(client),
                *source_tools(client),
                followup_run_tool(client, runtime),
            ],
            structured_output_model=Verdict,
            model=model,
        )
        result = await runtime.invoke(agent, prompt, turns=runtime.request_limit)
    if not isinstance(result.structured_output, Verdict):
        raise InvalidOutput("single agent produced no valid Verdict")
    return result.structured_output
