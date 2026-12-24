import asyncio
import dataclasses
import json
import os
from collections.abc import Iterator
from pathlib import Path

import httpx
import llm_compat
import pytest
from strands import Agent, tool
from strands.multiagent import GraphBuilder
from strands.types.exceptions import ContextWindowOverflowException

from doubleagent.runtime import (
    MODELS,
    BudgetExhausted,
    FakeModel,
    InvalidOutput,
    Runtime,
    config_file,
    load_env_files,
)
from doubleagent.schemas import Verdict

VERDICT = {
    "label": "Safe",
    "confidence": 0.9,
    "findings": [],
    "explanation": "nothing suspicious",
}


@tool
def do_nothing() -> str:
    """Do nothing."""
    return "ok"


@tool
async def sleep_five_seconds() -> str:
    """Sleep for a while."""
    await asyncio.sleep(5)
    return "late"


def test_request_limit_raises_budget_exhausted() -> None:
    rt = Runtime(request_limit=2)
    call = {"name": "do_nothing", "input": {}}
    model = FakeModel([call, call, call, "done"])
    agent = rt.agent("a", "sys", model_size="small", tools=[do_nothing], model=model)
    with pytest.raises(BudgetExhausted):
        asyncio.run(rt.invoke(agent, "go", turns=10))
    assert rt.usage().requests == 2


def test_followup_run_limit() -> None:
    rt = Runtime()
    rt.reserve_followup_run()
    rt.reserve_followup_run()
    with pytest.raises(BudgetExhausted):
        rt.reserve_followup_run()
    assert rt.usage().followup_runs == 2


def test_usage_counts_fake_calls() -> None:
    rt = Runtime()
    agent = rt.agent("a", "sys", model_size="small", model=FakeModel(["one", "two"]))
    asyncio.run(rt.invoke(agent, "first", turns=1))
    asyncio.run(rt.invoke(agent, "second", turns=1))
    usage = rt.usage()
    assert [f.name for f in dataclasses.fields(usage)] == [
        "requests",
        "input_tokens",
        "output_tokens",
        "cost_usd",
        "seconds",
        "followup_runs",
    ]
    with pytest.raises(dataclasses.FrozenInstanceError):
        usage.requests = 0  # ty: ignore[invalid-assignment]
    assert usage.requests == 2
    assert usage.cost_usd == 0


def test_invalid_structured_output_raises() -> None:
    rt = Runtime()
    model = FakeModel(["not json", "still not json", "nope"])
    agent = rt.agent("a", "sys", model_size="large", model=model)
    with pytest.raises(InvalidOutput):
        asyncio.run(rt.invoke(agent, "judge", turns=3, structured_output_model=Verdict))


def test_structured_output_returned() -> None:
    rt = Runtime()
    model = FakeModel([{"name": "Verdict", "input": VERDICT}])
    agent = rt.agent("a", "sys", model_size="large", model=model)
    result = asyncio.run(
        rt.invoke(agent, "judge", turns=3, structured_output_model=Verdict)
    )
    assert result.structured_output == Verdict.model_validate(VERDICT)


def test_turn_limit_without_output_raises_invalid() -> None:
    rt = Runtime()
    call = {"name": "do_nothing", "input": {}}
    model = FakeModel([call, call, call])
    agent = rt.agent("a", "sys", model_size="large", tools=[do_nothing], model=model)
    with pytest.raises(InvalidOutput):
        asyncio.run(rt.invoke(agent, "judge", turns=2, structured_output_model=Verdict))


def test_deadline_seconds_raises_timeout() -> None:
    rt = Runtime(deadline_seconds=0.2)
    model = FakeModel([{"name": "sleep_five_seconds", "input": {}}, "done"])
    agent = rt.agent(
        "a", "sys", model_size="small", tools=[sleep_five_seconds], model=model
    )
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

    llm_log = tmp_path / "llm_log.jsonl"
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    monkeypatch.setenv("LLM_RECORD_FILE", str(llm_log))
    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda *a, **k: httpx.MockTransport(respond)
    )
    rt = Runtime()
    agent = rt.agent("a", "sys", model_size="small")
    asyncio.run(rt.invoke(agent, "first", turns=1))
    asyncio.run(rt.invoke(agent, "second", turns=1))

    usage = rt.usage()
    assert usage.requests == 2
    assert (usage.input_tokens, usage.output_tokens) == (40, 20)
    assert usage.cost_usd == pytest.approx(0.02)
    assert bodies[0]["model"] == MODELS["small"]
    assert bodies[0]["provider"] == {"data_collection": "deny", "ignore": ["groq"]}
    assert len(llm_log.read_text().splitlines()) == 2


def _history_then_overflow(limit: int) -> tuple[Runtime, Agent]:
    """Three plain turns, then a context overflow that forces a summary call."""
    rt = Runtime(request_limit=limit)
    model = FakeModel(
        [
            "one",
            "two",
            "three",
            ContextWindowOverflowException("too long"),
            "summary",
            "four",
        ]
    )
    agent = rt.agent("a", "sys", model_size="small", model=model)
    for prompt in ("p1", "p2", "p3"):
        asyncio.run(rt.invoke(agent, prompt, turns=1))
    return rt, agent


def test_summary_call_counts_toward_requests() -> None:
    rt, agent = _history_then_overflow(limit=30)
    asyncio.run(rt.invoke(agent, "p4", turns=2))  # the overflowed call uses a turn
    # 3 turns + overflowing call + summary + retried call
    assert rt.usage().requests == 6
    assert any("summary" in str(m["content"]) for m in agent.messages)


def test_summary_call_can_exhaust_budget() -> None:
    rt, agent = _history_then_overflow(limit=4)
    with pytest.raises(BudgetExhausted):
        asyncio.run(rt.invoke(agent, "p4", turns=2))
    assert rt.usage().requests == 4


def test_followup_overrun_in_tool_ends_verdict() -> None:
    rt = Runtime()

    @tool
    def order_followup_run() -> str:
        """Order a follow-up sandbox run."""
        rt.reserve_followup_run()
        return "report"

    call = {"name": "order_followup_run", "input": {}}
    model = FakeModel([call, call, call, "done"])
    agent = rt.agent(
        "a", "sys", model_size="small", tools=[order_followup_run], model=model
    )
    with pytest.raises(BudgetExhausted, match="follow-up"):
        asyncio.run(rt.invoke(agent, "go", turns=10))
    assert rt.usage().followup_runs == 2


def test_openai_client_private_attribute_still_exists() -> None:
    """_UsageHookedClient relies on it; a version bump that drops it must fail here."""
    client = llm_compat.AsyncOpenAI(api_key="test-key")
    assert isinstance(getattr(client, "_client", None), httpx.AsyncClient), (
        "openai AsyncOpenAI no longer exposes its httpx client as `_client`; "
        "_UsageHookedClient can no longer attach the usage hook (cost/tokens)"
    )


def test_agent_level_output_model_is_enforced() -> None:
    """An output model given to agent() is checked by invoke() without repeating it."""
    rt = Runtime()
    call = {"name": "do_nothing", "input": {}}
    agent = rt.agent(
        "a",
        "sys",
        model_size="large",
        tools=[do_nothing],
        structured_output_model=Verdict,
        model=FakeModel([call, call, call]),
    )
    with pytest.raises(InvalidOutput):
        asyncio.run(rt.invoke(agent, "judge", turns=2))


def test_run_with_limits_deadline_applies_to_graph() -> None:
    rt = Runtime(deadline_seconds=0.2)
    model = FakeModel([{"name": "sleep_five_seconds", "input": {}}, "done"])
    builder = GraphBuilder()
    builder.add_node(
        rt.agent(
            "a", "sys", model_size="small", tools=[sleep_five_seconds], model=model
        ),
        "a",
    )
    graph = builder.build()
    with pytest.raises(TimeoutError):
        asyncio.run(rt.run_with_limits(graph.invoke_async("go")))


def test_run_with_limits_followup_overrun_in_graph() -> None:
    rt = Runtime()

    @tool
    def order_followup_run() -> str:
        """Order a follow-up sandbox run."""
        rt.reserve_followup_run()
        return "report"

    call = {"name": "order_followup_run", "input": {}}
    model = FakeModel([call, call, call, "done"])
    builder = GraphBuilder()
    builder.add_node(
        rt.agent(
            "a", "sys", model_size="small", tools=[order_followup_run], model=model
        ),
        "a",
    )
    graph = builder.build()
    with pytest.raises(BudgetExhausted, match="follow-up"):
        asyncio.run(rt.run_with_limits(graph.invoke_async("go")))


def test_run_with_limits_request_limit_in_graph() -> None:
    rt = Runtime(request_limit=1)
    call = {"name": "do_nothing", "input": {}}
    model = FakeModel([call, "done"])
    builder = GraphBuilder()
    builder.add_node(
        rt.agent("a", "sys", model_size="small", tools=[do_nothing], model=model), "a"
    )
    graph = builder.build()
    with pytest.raises(BudgetExhausted, match="request limit"):
        asyncio.run(rt.run_with_limits(graph.invoke_async("go")))


def test_usage_tolerates_null_fields() -> None:
    rt = Runtime()
    body = {"usage": {"input_tokens": None, "output_tokens": 3, "cost": None}}
    asyncio.run(rt._record_usage(httpx.Response(200, json=body)))
    usage = rt.usage()
    assert (usage.input_tokens, usage.output_tokens, usage.cost_usd) == (
        0,
        3,
        0,
    )


def test_run_with_limits_rejects_expired_deadline() -> None:
    rt = Runtime(deadline_seconds=0)

    async def instant() -> str:
        return "never runs"

    with pytest.raises(TimeoutError):
        asyncio.run(rt.run_with_limits(instant()))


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
    result = asyncio.run(
        rt.invoke(rt.agent("a", "sys", model_size="small"), "go", turns=1)
    )

    assert result.stop_reason == "end_turn"
    assert sent == 2
    usage = rt.usage()
    assert usage.requests == 1
    assert (usage.input_tokens, usage.output_tokens) == (20, 10)
    assert usage.cost_usd == pytest.approx(0.01)


def test_model_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOUBLEAGENT_MODEL_SMALL", "openai/gpt-oss-safeguard-20b")
    monkeypatch.setenv("DOUBLEAGENT_MODEL_LARGE", " ")
    rt = Runtime()
    assert (
        rt._openrouter_model("small").config["model_id"]
        == "openai/gpt-oss-safeguard-20b"
    )
    assert rt._openrouter_model("large").config["model_id"] == MODELS["large"]
    assert rt.models_used == {"openai/gpt-oss-safeguard-20b", MODELS["large"]}


SETTING = "DOUBLEAGENT_TEST_SETTING"


@pytest.fixture
def user_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    # load_dotenv writes straight into os.environ; set-then-delete makes
    # monkeypatch remember and undo whatever it adds.
    monkeypatch.setenv(SETTING, "")
    monkeypatch.delenv(SETTING)
    config = tmp_path / "doubleagent" / "env"
    config.parent.mkdir()
    config.write_text(f"{SETTING}=from-config\n")
    load_env_files.cache_clear()
    yield
    load_env_files.cache_clear()


@pytest.mark.usefixtures("user_config")
def test_user_config_file_is_loaded() -> None:
    load_env_files()
    assert os.environ[SETTING] == "from-config"


@pytest.mark.usefixtures("user_config")
def test_user_config_file_does_not_override_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SETTING, "already-set")
    load_env_files()
    assert os.environ[SETTING] == "already-set"


@pytest.mark.usefixtures("user_config")
def test_unreadable_user_config_is_skipped() -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read a mode-000 file")
    config = config_file()
    config.chmod(0)
    try:
        load_env_files()
    finally:
        config.chmod(0o600)
    assert SETTING not in os.environ


def test_missing_user_config_is_fine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.delenv(SETTING, raising=False)
    load_env_files.cache_clear()
    load_env_files()
    load_env_files.cache_clear()


def test_config_file_defaults_to_home_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert config_file() == tmp_path / ".config" / "doubleagent" / "env"
