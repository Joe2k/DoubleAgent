"""Strands Graph helpers shared by the pipeline and specialists architectures."""

import asyncio
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from strands import Agent
from strands.agent.agent_result import AgentResult
from strands.telemetry import EventLoopMetrics
from strands.types.content import ContentBlock

from doubleagent.agents.prompts import Findings
from doubleagent.runtime import InvalidOutput
from doubleagent.schemas import Finding

# Model calls in which an analyst's tool calls run; it answers on the next one. A
# refused tool call and Strands forcing a missed structured output add one each; the
# hard limit of ANALYST_TURNS + 3 requests leaves one more to spare.
ANALYST_TURNS = 6

# Quotes are package text; the Investigator sees at most this much of each. A prefix of
# a valid quote is still valid.
MAX_QUOTE_CHARS = 200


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


def run_analyst(agent: Agent, prompt: str) -> Awaitable[AgentResult]:
    """Run an analyst built with tools limited to ANALYST_TURNS; past its request
    bound it stops without Findings (InvalidOutput downstream)."""
    return agent.invoke_async(prompt, limits={"turns": ANALYST_TURNS + 3})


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


_LINE_RANGE = re.compile(r"(:[1-9][0-9]*)-[0-9]+$")


def first_line_refs(findings: list[Finding]) -> list[Finding]:
    """Small models cite line ranges (`index.js:13-14`); refs name one line, so keep
    the first. A multi-line quote is still checked from there."""
    return [
        f.model_copy(update={"ref": _LINE_RANGE.sub(r"\1", f.ref)}) for f in findings
    ]


def cut_quotes(findings: list[Finding]) -> list[Finding]:
    return [f.model_copy(update={"quote": f.quote[:MAX_QUOTE_CHARS]}) for f in findings]
