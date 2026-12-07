"""Single-agent baseline: one large agent with every tool, under the same Runtime limits."""

from strands.models import Model

from doubleagent.agents.prompts import (
    SINGLE,
    sample_metadata_text,
    source_prompt_extra,
    wrap_untrusted,
)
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
        f"{sample_metadata_text(sample, report, include_sample_id=True)}\n"
        f"Behavior report:\n{wrap_untrusted(report.model_dump_json())}"
        f"{source_prompt_extra(sample, sandbox)}"
    )
    with sandbox_client(sandbox) as client:
        agent = runtime.agent(
            "single_agent",
            SINGLE,
            model_size="large",
            tools=[
                # Told to answer with requests to spare, as the analysts are: a
                # refused call, the answer, a forced structured output, one retry.
                *trace_tools(client, runtime.request_limit - 4),
                *source_tools(client, runtime.request_limit - 4),
                followup_run_tool(client, runtime, runtime.request_limit - 4),
            ],
            structured_output_model=Verdict,
            model=model,
        )
        # One turn more than requests, so running out ends in BudgetExhausted (the
        # request hook fires first), as in every other arm, not in a turn-limit stop.
        result = await runtime.invoke(agent, prompt, turns=runtime.request_limit + 1)
    if not isinstance(result.structured_output, Verdict):
        raise InvalidOutput("single agent produced no valid Verdict")
    return result.structured_output
