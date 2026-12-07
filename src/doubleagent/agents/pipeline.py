"""Pipeline architecture: sandbox report -> Log Reader (small) -> Investigator (large) -> Verdict.

Strands' Graph gives every node the original task, so the task holds only package
metadata and the run id. The Log Reader is an `OwnInputNode` that reads its own prompt,
which carries the wrapped report. The Investigator gets the task plus the Log Reader's
findings, wrapped as untrusted data and not verified: whatever evidence the Log Reader
drops is lost.
"""

from strands.agent.agent_result import AgentResult
from strands.models import Model
from strands.multiagent import GraphBuilder
from strands.types.exceptions import StructuredOutputException

from doubleagent.agents.graph import (
    ANALYST_TURNS,
    INVESTIGATOR_REQUESTS,
    OwnInputNode,
    analyst_findings,
    cut_quotes,
    run_analyst,
    text_result,
    without_sample_id,
)
from doubleagent.agents.prompts import (
    LOG_READER,
    PIPELINE_INVESTIGATOR,
    Findings,
    sample_metadata_text,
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
    log_reader_prompt = (
        f"{sample_metadata_text(sample, report, include_sample_id=True)}\n"
        f"Behavior report:\n{wrap_untrusted(report.model_dump_json())}"
    )
    with sandbox_client(sandbox) as client:
        log_reader = runtime.agent(
            "log_reader",
            LOG_READER,
            model_size="small",
            tools=trace_tools(client, ANALYST_TURNS),
            structured_output_model=Findings,
            model=model,
        )
        investigator = runtime.agent(
            "investigator",
            PIPELINE_INVESTIGATOR,
            model_size="large",
            structured_output_model=Verdict,
            model=model,
        )

        log_findings = ""

        async def decide() -> AgentResult:
            return await investigator.invoke_async(
                f"{sample_metadata_text(sample, report)}\n{log_findings}",
                limits={"turns": INVESTIGATOR_REQUESTS},
            )

        async def read_log() -> AgentResult:
            found = analyst_findings(await run_analyst(log_reader, log_reader_prompt))
            found = without_sample_id(found, sample.id)
            findings_json = Findings(findings=cut_quotes(found)).model_dump_json()
            nonlocal log_findings
            log_findings = f"Log Reader findings:\n{wrap_untrusted(findings_json)}"
            return text_result(log_findings)

        builder = GraphBuilder()
        builder.add_node(OwnInputNode(read_log), "log_reader")
        builder.add_node(OwnInputNode(decide), "investigator")
        builder.add_edge("log_reader", "investigator")
        builder.set_entry_point("log_reader")
        graph = builder.build()
        try:
            result = await runtime.run_with_limits(
                graph.invoke_async(sample_metadata_text(sample, report))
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
