import asyncio
import json
from pathlib import Path

import httpx
import llm_compat
import pytest
from strands import Agent, tool
from strands.multiagent import GraphBuilder
from strands.types.exceptions import ContextWindowOverflowException

from doubleagent.runtime import (
    PROFILES,
    BudgetExhausted,
    InvalidOutput,
    Runtime,
    fake_model,
)
from doubleagent.schemas import Verdict

VERDICT = {
    "label": "Safe",
    "confidence": 0.9,
    "evidence": [],
    "explanation": "nothing suspicious",
}


@tool
def noop() -> str:
    """Do nothing."""
    return "ok"


@tool
async def slow() -> str:
    """Sleep for a while."""
    await asyncio.sleep(5)
    return "late"


def test_request_limit_raises_budget_exhausted() -> None:
    rt = Runtime(request_limit=2)
    call = {"name": "noop", "input": {}}
    model = fake_model([call, call, call, "done"])
    agent = rt.agent("a", "sys", role="small", tools=[noop], model=model)
    with pytest.raises(BudgetExhausted):
        asyncio.run(rt.invoke(agent, "go", turns=10))
    assert rt.usage()["requests"] == 2


def test_followup_limit() -> None:
    rt = Runtime()
    rt.use_followup()
    rt.use_followup()
    with pytest.raises(BudgetExhausted):
        rt.use_followup()
    assert rt.usage()["followups"] == 2


def test_usage_counts_fake_calls() -> None:
    rt = Runtime()
    agent = rt.agent("a", "sys", role="small", model=fake_model(["one", "two"]))
    asyncio.run(rt.invoke(agent, "first", turns=1))
    asyncio.run(rt.invoke(agent, "second", turns=1))
    usage = rt.usage()
    assert set(usage) == {
        "requests",
        "input_tokens",
        "output_tokens",
        "cost_usd",
        "seconds",
        "followups",
    }
    assert usage["requests"] == 2
    assert usage["cost_usd"] == 0


def test_invalid_structured_output_raises() -> None:
    rt = Runtime()
    model = fake_model(["not json", "still not json", "nope"])
    agent = rt.agent("a", "sys", role="large", model=model)
    with pytest.raises(InvalidOutput):
        asyncio.run(rt.invoke(agent, "judge", turns=3, structured_output_model=Verdict))


def test_structured_output_returned() -> None:
    rt = Runtime()
    model = fake_model([{"name": "Verdict", "input": VERDICT}])
    agent = rt.agent("a", "sys", role="large", model=model)
    result = asyncio.run(
        rt.invoke(agent, "judge", turns=3, structured_output_model=Verdict)
    )
    assert result.structured_output == Verdict.model_validate(VERDICT)


def test_turn_limit_without_output_raises_invalid() -> None:
    rt = Runtime()
    call = {"name": "noop", "input": {}}
    model = fake_model([call, call, call])
    agent = rt.agent("a", "sys", role="large", tools=[noop], model=model)
    with pytest.raises(InvalidOutput):
        asyncio.run(rt.invoke(agent, "judge", turns=2, structured_output_model=Verdict))


def test_task_seconds_raises_timeout() -> None:
    rt = Runtime(task_seconds=0.2)
    model = fake_model([{"name": "slow", "input": {}}, "done"])
    agent = rt.agent("a", "sys", role="small", tools=[slow], model=model)
    with pytest.raises(TimeoutError):
        asyncio.run(rt.invoke(agent, "go", turns=5))


def test_real_model_accounting_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OpenRouter path through llm-compat recording, served by a mock transport."""
    event = {
        "type": "response.completed",
        "response": {
            "id": "r1",
            "status": "completed",
            "output": [
                {
                    "type": "message",
                    "id": "m1",
                    "role": "assistant",
                    "status": "completed",
                    "content": [
                        {"type": "output_text", "text": "hi", "annotations": []}
                    ],
                }
            ],
            "usage": {
                "input_tokens": 20,
                "output_tokens": 10,
                "total_tokens": 30,
                "cost": 0.01,
            },
        },
    }
    bodies: list[dict] = []

    def respond(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=f"data: {json.dumps(event)}\n\n",
        )

    trace = tmp_path / "trace.jsonl"
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    monkeypatch.setenv("LLM_RECORD_FILE", str(trace))
    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda *a, **k: httpx.MockTransport(respond)
    )
    rt = Runtime()
    agent = rt.agent("a", "sys", role="small")
    asyncio.run(rt.invoke(agent, "first", turns=1))
    asyncio.run(rt.invoke(agent, "second", turns=1))

    usage = rt.usage()
    assert usage["requests"] == 2
    assert (usage["input_tokens"], usage["output_tokens"]) == (40, 20)
    assert usage["cost_usd"] == pytest.approx(0.02)
    assert bodies[0]["model"] == PROFILES["small"]
    assert bodies[0]["provider"] == {"data_collection": "deny"}
    assert len(trace.read_text().splitlines()) == 2


def _history_then_overflow(limit: int) -> tuple[Runtime, Agent]:
    """Three plain turns, then a context overflow that forces a summary call."""
    rt = Runtime(request_limit=limit)
    model = fake_model(
        [
            "one",
            "two",
            "three",
            ContextWindowOverflowException("too long"),
            "summary",
            "four",
        ]
    )
    agent = rt.agent("a", "sys", role="small", model=model)
    for prompt in ("p1", "p2", "p3"):
        asyncio.run(rt.invoke(agent, prompt, turns=1))
    return rt, agent


def test_summary_call_counts_toward_requests() -> None:
    rt, agent = _history_then_overflow(limit=30)
    asyncio.run(rt.invoke(agent, "p4", turns=2))  # the overflowed call uses a turn
    # 3 turns + overflowing call + summary + retried call
    assert rt.usage()["requests"] == 6
    assert any("summary" in str(m["content"]) for m in agent.messages)


def test_summary_call_can_exhaust_budget() -> None:
    rt, agent = _history_then_overflow(limit=4)
    with pytest.raises(BudgetExhausted):
        asyncio.run(rt.invoke(agent, "p4", turns=2))
    assert rt.usage()["requests"] == 4


def test_followup_overrun_in_tool_ends_verdict() -> None:
    rt = Runtime()

    @tool
    def rerun() -> str:
        """Order a follow-up sandbox run."""
        rt.use_followup()
        return "report"

    call = {"name": "rerun", "input": {}}
    model = fake_model([call, call, call, "done"])
    agent = rt.agent("a", "sys", role="small", tools=[rerun], model=model)
    with pytest.raises(BudgetExhausted, match="follow-up"):
        asyncio.run(rt.invoke(agent, "go", turns=10))
    assert rt.usage()["followups"] == 2


def test_private_attributes_still_exist() -> None:
    """Runtime relies on these; a version bump that drops them must fail here."""
    client = llm_compat.AsyncOpenAI(api_key="test-key")
    assert isinstance(getattr(client, "_client", None), httpx.AsyncClient), (
        "openai AsyncOpenAI no longer exposes its httpx client as `_client`; "
        "Runtime._model can no longer attach the usage hook (cost/tokens)"
    )
    rt = Runtime()
    agent = rt.agent(
        "a", "sys", role="small", structured_output_model=Verdict, model=fake_model([])
    )
    assert getattr(agent, "_default_structured_output_model", None) is Verdict, (
        "strands Agent renamed `_default_structured_output_model`; Runtime.invoke "
        "would stop raising InvalidOutput for agent-level structured output"
    )


def test_guard_deadline_applies_to_graph() -> None:
    rt = Runtime(task_seconds=0.2)
    model = fake_model([{"name": "slow", "input": {}}, "done"])
    builder = GraphBuilder()
    builder.add_node(rt.agent("a", "sys", role="small", tools=[slow], model=model), "a")
    graph = builder.build()
    with pytest.raises(TimeoutError):
        asyncio.run(rt.guard(graph.invoke_async("go")))


def test_guard_followup_overrun_in_graph() -> None:
    rt = Runtime()

    @tool
    def rerun() -> str:
        """Order a follow-up sandbox run."""
        rt.use_followup()
        return "report"

    call = {"name": "rerun", "input": {}}
    model = fake_model([call, call, call, "done"])
    builder = GraphBuilder()
    builder.add_node(
        rt.agent("a", "sys", role="small", tools=[rerun], model=model), "a"
    )
    graph = builder.build()
    with pytest.raises(BudgetExhausted, match="follow-up"):
        asyncio.run(rt.guard(graph.invoke_async("go")))


def test_guard_request_limit_in_graph() -> None:
    rt = Runtime(request_limit=1)
    call = {"name": "noop", "input": {}}
    model = fake_model([call, "done"])
    builder = GraphBuilder()
    builder.add_node(rt.agent("a", "sys", role="small", tools=[noop], model=model), "a")
    graph = builder.build()
    with pytest.raises(BudgetExhausted, match="request limit"):
        asyncio.run(rt.guard(graph.invoke_async("go")))


def test_usage_tolerates_null_fields() -> None:
    rt = Runtime()
    body = {"usage": {"input_tokens": None, "output_tokens": 3, "cost": None}}
    asyncio.run(rt._record_usage(httpx.Response(200, json=body)))
    usage = rt.usage()
    assert (usage["input_tokens"], usage["output_tokens"], usage["cost_usd"]) == (
        0,
        3,
        0,
    )


def test_guard_rejects_expired_deadline() -> None:
    rt = Runtime(task_seconds=0)

    async def instant() -> str:
        return "never runs"

    with pytest.raises(TimeoutError):
        asyncio.run(rt.guard(instant()))


def test_transient_502_is_retried_and_not_accounted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 502 with an HTML body is retried; only the 200's usage counts."""
    event = {
        "type": "response.completed",
        "response": {
            "id": "r1",
            "status": "completed",
            "output": [
                {
                    "type": "message",
                    "id": "m1",
                    "role": "assistant",
                    "status": "completed",
                    "content": [
                        {"type": "output_text", "text": "hi", "annotations": []}
                    ],
                }
            ],
            "usage": {
                "input_tokens": 20,
                "output_tokens": 10,
                "total_tokens": 30,
                "cost": 0.01,
            },
        },
    }
    replies = [
        httpx.Response(
            502, headers={"content-type": "text/html"}, content=b"<html>Bad</html>"
        ),
        httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=f"data: {json.dumps(event)}\n\n",
        ),
    ]
    sent = 0

    def respond(request: httpx.Request) -> httpx.Response:
        nonlocal sent
        sent += 1
        return replies.pop(0)

    def transport(*args: object, **kwargs: object) -> httpx.MockTransport:
        return httpx.MockTransport(respond)

    # Live (no record/replay) mode: the OpenAI SDK's own httpx client builds the
    # transport inside httpx._client, so patch it there too.
    monkeypatch.delenv("LLM_RECORD_FILE", raising=False)
    monkeypatch.delenv("LLM_REPLAY_FILE", raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", transport)
    monkeypatch.setattr(httpx._client, "AsyncHTTPTransport", transport)
    rt = Runtime()
    result = asyncio.run(rt.invoke(rt.agent("a", "sys", role="small"), "go", turns=1))

    assert result.stop_reason == "end_turn"
    assert sent == 2
    usage = rt.usage()
    assert usage["requests"] == 1
    assert (usage["input_tokens"], usage["output_tokens"]) == (20, 10)
    assert usage["cost_usd"] == pytest.approx(0.01)
