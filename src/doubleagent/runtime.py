"""Shared model runtime: one per verdict, so every arm runs under the same limits.

Ported from arc-agi-Joe2k's runtime. Build agents with `Runtime.agent` and run
them with `Runtime.invoke`; anything else bypasses the limits and accounting.

- Requests: every model call (real or fake, including context summaries) is
  counted in a Strands `BeforeModelCallEvent` hook, which raises
  `BudgetExhausted` past `request_limit`.
- Follow-up runs: `reserve_followup_run` past `followup_run_limit` raises
  `BudgetExhausted` and ends the verdict even when raised inside a tool
  (Strands would otherwise turn it into a tool result the model sees).
- Tokens and cost: parsed from each OpenRouter response's `usage` by an httpx
  response hook on the llm-compat client (record/replay still applies). Fake
  calls cost nothing.
- Time: `deadline_seconds` of wall clock from construction; `invoke` and
  `run_with_limits` raise `TimeoutError` when it runs out. Summary calls run on
  a separate thread the outer timeout cannot cancel, so each real HTTP attempt
  is capped at `HTTP_TIMEOUT_SECONDS`; with `HTTP_RETRIES` retries on transient
  429/5xx, one summary call can block for about 3 x 120 s in the worst case.
"""

import asyncio
import contextlib
import functools
import json
import os
import threading
import time
import weakref
from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import llm_compat
from dotenv import load_dotenv
from llm_compat.strands import OpenRouterModel
from pydantic import BaseModel
from strands import Agent
from strands.agent.agent_result import AgentResult
from strands.agent.conversation_manager import (
    NullConversationManager,
    SummarizingConversationManager,
)
from strands.agent.conversation_manager.summarizing_conversation_manager import (
    DEFAULT_SUMMARIZATION_PROMPT,
)
from strands.hooks import BeforeModelCallEvent
from strands.models import Model
from strands.tools.executors import SequentialToolExecutor
from strands.types.exceptions import StructuredOutputException
from strands.types.streaming import StreamEvent

# Pinned ids only: replays need the exact model. gpt-oss-20b, the first small model,
# often broke tool calls and forced structured output on dev.
MODELS: dict[str, str] = {
    "small": "deepseek/deepseek-v4.1-flash-1017",
    "large": "deepseek/deepseek-v4.1-flash-1017",
}
# Dev-set comparison candidates.
# Override a model size with DOUBLEAGENT_MODEL_SMALL / DOUBLEAGENT_MODEL_LARGE (any OpenRouter id).
# Replays need the same DOUBLEAGENT_MODEL_* values as the recording run; persist `models_used` with each verdict.
MODEL_CANDIDATES: dict[str, tuple[str, ...]] = {
    "small": ("deepseek/deepseek-v4.1-flash-1017", "openai/gpt-oss-20b"),
    "large": ("deepseek/deepseek-v4.1-flash-1017", "deepseek/deepseek-v4-flash-0731"),
}
# Groq's gpt-oss host often failed to parse tool calls ("tool_use_failed"); keep it out.
OPENROUTER_PROVIDER: dict[str, Any] = {"data_collection": "deny", "ignore": ["groq"]}
HTTP_TIMEOUT_SECONDS = 120  # seconds per real HTTP attempt
HTTP_RETRIES = 2  # transient 429/5xx; requests are counted once, by the Strands hook


@dataclass(frozen=True)
class Usage:
    """One verdict's resource use; field names match `Attempt`."""

    requests: int
    input_tokens: int
    output_tokens: int
    cost_usd: float
    seconds: float
    followup_runs: int


class BudgetExhausted(RuntimeError):
    """A request or follow-up run limit was exceeded."""


class InvalidOutput(RuntimeError):
    """The agent did not return a valid structured output."""


class Runtime:
    """Model access, shared limits and accounting for one verdict.

    Construct one Runtime per verdict: the `deadline_seconds` (600 s) clock
    starts at construction, and every limit is shared by all agents it builds.
    Architectures that orchestrate agents (Graph/Swarm) must wrap the whole
    invocation in `rt.run_with_limits(...)`; `invoke` already does.
    """

    def __init__(
        self,
        request_limit: int = 30,
        followup_run_limit: int = 2,
        deadline_seconds: float = 600,
    ) -> None:
        self.request_limit = request_limit
        self.followup_run_limit = followup_run_limit
        self.deadline_seconds = deadline_seconds
        self._started = time.monotonic()
        self._requests = 0
        self._followup_runs = 0
        self._input_tokens = 0
        self._output_tokens = 0
        self._cost_usd = 0.0
        self._models_used: set[str] = set()
        # Expected structured output per agent, read back by `invoke`.
        self._output_models: weakref.WeakKeyDictionary[Agent, type[BaseModel]] = (
            weakref.WeakKeyDictionary()
        )
        self._exhausted: str | None = None  # set once any limit is overrun
        self._lock = threading.Lock()  # summaries count from another thread

    @property
    def models_used(self) -> frozenset[str]:
        """OpenRouter model ids this runtime built; persist with each verdict."""
        return frozenset(self._models_used)

    def reserve_followup_run(self) -> None:
        """Claim one follow-up run; BudgetExhausted past `followup_run_limit`."""
        with self._lock:
            if self._followup_runs >= self.followup_run_limit:
                self._exhausted = (
                    f"follow-up run limit {self.followup_run_limit} reached"
                )
                raise BudgetExhausted(self._exhausted)
            self._followup_runs += 1

    def usage(self) -> Usage:
        with self._lock:
            return Usage(
                requests=self._requests,
                input_tokens=self._input_tokens,
                output_tokens=self._output_tokens,
                cost_usd=self._cost_usd,
                seconds=time.monotonic() - self._started,
                followup_runs=self._followup_runs,
            )

    def _count_request(self, event: BeforeModelCallEvent) -> None:
        with self._lock:
            if not self._exhausted and self._requests >= self.request_limit:
                self._exhausted = f"request limit {self.request_limit} reached"
            if self._exhausted:
                raise BudgetExhausted(self._exhausted)
            self._requests += 1

    async def _record_usage(self, response: httpx.Response) -> None:
        """Add a response's tokens and cost (JSON or Responses SSE stream).

        Never raises: an error status or odd body must not break the SDK's
        request/retry flow, so it simply adds nothing.
        """
        if response.status_code >= 400:
            return
        await response.aread()
        try:
            completed: Any = {}
            if response.headers.get("content-type", "").startswith("application/json"):
                completed = response.json()
            else:
                for line in response.text.splitlines():
                    if not line.startswith("data: ") or line[6:] == "[DONE]":
                        continue
                    packet = json.loads(line[6:])
                    if isinstance(packet, dict) and packet.get("type") in (
                        "response.completed",
                        "response.incomplete",
                        "response.failed",
                    ):
                        completed = packet.get("response")
            usage = completed.get("usage") or {}
            tokens_in = int(usage.get("input_tokens") or 0)
            tokens_out = int(usage.get("output_tokens") or 0)
            cost = float(usage.get("cost") or 0)
        except ValueError, TypeError, AttributeError:
            return
        with self._lock:
            self._input_tokens += tokens_in
            self._output_tokens += tokens_out
            self._cost_usd += cost

    def _openrouter_model(self, model_size: str) -> OpenRouterModel:
        load_env_files()  # OPENROUTER_API_KEY, DOUBLEAGENT_MODEL_*
        model_id = (
            os.environ.get(f"DOUBLEAGENT_MODEL_{model_size.upper()}", "").strip()
            or MODELS[model_size]
        )
        with self._lock:
            self._models_used.add(model_id)
        return OpenRouterModel(
            client_class=_UsageHookedClient,
            client_args={
                "max_retries": HTTP_RETRIES,
                "timeout": HTTP_TIMEOUT_SECONDS,
                "usage_hook": self._record_usage,
            },
            model_id=model_id,
            params={"extra_body": {"provider": OPENROUTER_PROVIDER}},
            stateful=False,
        )

    def agent(
        self,
        name: str,
        system_prompt: str,
        *,
        model_size: str,
        tools: Sequence[Any] = (),
        structured_output_model: type[BaseModel] | None = None,
        model: Model | None = None,
    ) -> Agent:
        """Create an agent on `MODELS[model_size]` (or `model`, e.g. `FakeModel`)."""
        model = model if model is not None else self._openrouter_model(model_size)
        # Summaries go through their own agent so the request hook counts them.
        summarizer = Agent(
            name=f"{name}-summarizer",
            model=model,
            system_prompt=DEFAULT_SUMMARIZATION_PROMPT,
            callback_handler=None,
            conversation_manager=NullConversationManager(),
            retry_strategy=None,
        )
        summarizer.add_hook(self._count_request, BeforeModelCallEvent)
        agent = Agent(
            name=name,
            model=model,
            system_prompt=system_prompt,
            tools=list(tools),
            structured_output_model=structured_output_model,
            callback_handler=None,
            # ponytail: summarizes only on context overflow; proactive compression
            # needs a per-model context window table.
            conversation_manager=SummarizingConversationManager(
                summary_ratio=0.7,
                preserve_recent_messages=2,
                pin_first=1,
                summarization_agent=summarizer,
            ),
            tool_executor=SequentialToolExecutor(),
            retry_strategy=None,
        )
        agent.add_hook(self._count_request, BeforeModelCallEvent)
        if structured_output_model is not None:
            self._output_models[agent] = structured_output_model
        return agent

    async def invoke(
        self,
        agent: Agent,
        prompt: str,
        *,
        turns: int,
        structured_output_model: type[BaseModel] | None = None,
    ) -> AgentResult:
        """Run `agent` for at most `turns` model calls within the verdict deadline.

        Raises BudgetExhausted, TimeoutError, or InvalidOutput (structured output
        expected but missing or invalid).
        """
        expected = structured_output_model or self._output_models.get(agent)
        invocation = agent.invoke_async(
            prompt,
            limits={"turns": turns},
            structured_output_model=structured_output_model,
        )
        try:
            result = await self.run_with_limits(invocation)
        except StructuredOutputException as e:
            raise InvalidOutput(str(e)) from e
        if expected is not None and not isinstance(result.structured_output, expected):
            raise InvalidOutput(
                f"no valid {expected.__name__} (stop: {result.stop_reason})"
            )
        return result

    async def run_with_limits[T](self, awaitable: Awaitable[T]) -> T:
        """Await `awaitable` under the verdict deadline and budget.

        Raises TimeoutError when the deadline passes, and BudgetExhausted when
        any limit was overrun while awaiting, even if Strands (or a Graph/Swarm)
        wrapped the error, turned it into a tool result, or returned normally.
        """
        try:
            if self._exhausted:
                raise BudgetExhausted(self._exhausted)
            remaining = self._started + self.deadline_seconds - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"verdict deadline of {self.deadline_seconds} s passed"
                )
            async with asyncio.timeout(remaining):
                result = await awaitable
        except Exception as e:
            if self._exhausted and not isinstance(e, BudgetExhausted):
                raise BudgetExhausted(self._exhausted) from e
            raise
        finally:
            if asyncio.iscoroutine(awaitable):
                awaitable.close()  # no "never awaited" warning when we bail early
        if self._exhausted:
            raise BudgetExhausted(self._exhausted)
        return result


def config_file() -> Path:
    """User config written by `doubleagent setup`, for installs without a repo."""
    config_home = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(config_home) / "doubleagent" / "env"


@functools.cache
def load_env_files() -> None:
    """The repo .env and real environment variables win over the user config."""
    load_dotenv()  # never overrides variables already in the environment
    path = config_file()
    if path.is_file():
        # An unreadable config is skipped, not fatal: the key check reports it.
        with contextlib.suppress(OSError):
            load_dotenv(path, override=False)


class _UsageHookedClient(llm_compat.AsyncOpenAI):
    """llm-compat client (keeps record/replay) that reports each response to
    `usage_hook`. Record/replay rejects an injected http_client, so the hook is
    attached to the httpx client llm-compat built."""

    def __init__(
        self, *, usage_hook: Callable[[httpx.Response], Awaitable[None]], **kwargs: Any
    ) -> None:
        super().__init__(**kwargs)
        hooks = self._client.event_hooks
        self._client.event_hooks = {
            **hooks,
            "response": [*hooks["response"], usage_hook],
        }


class FakeModel(Model):
    """Zero-cost scripted model for tests; its calls count toward request_limit.

    One scripted reply per model call: str -> text reply, dict
    {"name", "input"} -> one tool call, exception instance -> raised (e.g.
    ContextWindowOverflowException).
    """

    def __init__(self, responses: list[str | dict | Exception]) -> None:
        self.responses = list(responses)
        self.config: dict[str, Any] = {}

    def update_config(self, **model_config: Any) -> None:
        self.config.update(model_config)

    def get_config(self) -> dict[str, Any]:
        return self.config

    def structured_output(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError("use Runtime.invoke(structured_output_model=...)")

    async def stream(self, *args: Any, **kwargs: Any) -> AsyncGenerator[StreamEvent]:
        if not self.responses:
            raise RuntimeError("fake model has no scripted responses left")
        reply = self.responses.pop(0)
        if isinstance(reply, Exception):
            raise reply
        yield {"messageStart": {"role": "assistant"}}
        if isinstance(reply, str):
            yield {"contentBlockStart": {"start": {}}}
            yield {"contentBlockDelta": {"delta": {"text": reply}}}
            stop = "end_turn"
        else:
            name, payload = str(reply["name"]), json.dumps(reply.get("input", {}))
            tool_id = f"fake-{len(self.responses)}"
            yield {
                "contentBlockStart": {
                    "start": {"toolUse": {"name": name, "toolUseId": tool_id}}
                }
            }
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": payload}}}}
            stop = "tool_use"
        yield {"contentBlockStop": {}}
        yield {"messageStop": {"stopReason": stop}}
        yield {
            "metadata": {
                "usage": {"inputTokens": 0, "outputTokens": 0, "totalTokens": 0},
                "metrics": {"latencyMs": 0},
            }
        }
