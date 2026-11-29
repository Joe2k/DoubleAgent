"""Exercise native Strands tool loops over the transparent HTTP shims."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from io import TextIOWrapper
from pathlib import Path
from typing import Any, Literal

import httpx
import openai
import pytest

pytest.importorskip("strands")

from strands import Agent, tool
from strands.hooks import BeforeModelCallEvent
from strands.models import (
    OpenAIModel as NativeChat,
)
from strands.models import (
    OpenAIResponsesModel as NativeResponses,
)
from strands.multiagent import GraphBuilder

from llm_compat import _session, trace_session
from llm_compat._errors import (
    CompatConfigError,
    ReplayExhaustedError,
    ReplayMismatchError,
)
from llm_compat.strands import OpenAIModel, OpenAIResponsesModel

MODELS = [(OpenAIModel, NativeChat), (OpenAIResponsesModel, NativeResponses)]
CLIENT_ARGS: dict[str, Any] = {
    "api_key": "explicit-key",
    "base_url": "https://provider.test/v1",
    "max_retries": 0,
    "timeout": 5.0,
    "default_headers": {"X-Course-Test": "preserved"},
}


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "LLM_RECORD_FILE",
        "LLM_REPLAY_FILE",
        "OPENROUTER_API_KEY",
        "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)


@tool
def double(number: int) -> int:
    """Double a number.

    Args:
        number: Number to double.
    """
    return number * 2


def response_body(responses: bool, text: str | None) -> bytes:
    events: list[dict[str, Any]]
    if responses:
        if text is None:
            events = [
                {
                    "type": "response.output_item.added",
                    "output_index": 0,
                    "item": {
                        "type": "function_call",
                        "id": "fc_double",
                        "call_id": "call_double",
                        "name": "double",
                        "arguments": "",
                    },
                },
                {
                    "type": "response.function_call_arguments.delta",
                    "item_id": "fc_double",
                    "output_index": 0,
                    "delta": '{"number": 3}',
                },
            ]
        else:
            events = [{"type": "response.output_text.delta", "delta": text}]
        events.append(
            {
                "type": "response.completed",
                "response": {
                    "id": "resp_done",
                    "status": "completed",
                    "usage": {
                        "input_tokens": 10,
                        "output_tokens": 5,
                        "total_tokens": 15,
                    },
                },
            }
        )
    else:
        delta = (
            {
                "tool_calls": [
                    {
                        "index": 0,
                        "id": "call_double",
                        "type": "function",
                        "function": {"name": "double", "arguments": '{"number": 3}'},
                    }
                ]
            }
            if text is None
            else {"content": text}
        )
        events = [
            {
                "id": "chatcmpl_test",
                "object": "chat.completion.chunk",
                "created": 1,
                "model": "test-model",
                "choices": [
                    {
                        "index": 0,
                        "delta": delta,
                        "finish_reason": "tool_calls" if text is None else "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 10,
                    "completion_tokens": 5,
                    "total_tokens": 15,
                },
            }
        ]
    return "".join(f"data: {json.dumps(event)}\n\n" for event in events).encode()


class TrackedTransport(httpx.MockTransport):
    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        super().__init__(handler)
        self.closed = False

    async def aclose(self) -> None:
        self.closed = True
        await super().aclose()


def setup_network(
    monkeypatch: pytest.MonkeyPatch, responses: bool, outputs: list[str | None]
) -> tuple[list[httpx.Request], list[TrackedTransport], list[TextIOWrapper]]:
    requests: list[httpx.Request] = []
    transports: list[TrackedTransport] = []
    files: list[TextIOWrapper] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=response_body(responses, outputs[len(requests) - 1]),
        )

    def transport(**kwargs: Any) -> TrackedTransport:
        instance = TrackedTransport(respond)
        transports.append(instance)
        return instance

    def trace_file(path: str, mode: Literal["a"]) -> TextIOWrapper:
        handle = open(path, mode)  # noqa: SIM115 -- transport owns it
        files.append(handle)
        return handle

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", transport)
    monkeypatch.setattr(_session, "open", trace_file, raising=False)
    return requests, transports, files


def build_model(
    model_type: type[OpenAIModel | OpenAIResponsesModel],
) -> OpenAIModel | OpenAIResponsesModel:
    return model_type(
        client_args=dict(CLIENT_ARGS),
        model_id="test-model",
        params={"extra_body": {"provider": {"only": ["example"]}}},
    )


@pytest.mark.parametrize(("model_type", "native_type"), MODELS)
@pytest.mark.parametrize("explicit_session", [False, True])
def test_tool_rounds_record_replay_and_close_resources(
    model_type: type[OpenAIModel | OpenAIResponsesModel],
    native_type: type[NativeChat | NativeResponses],
    explicit_session: bool,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    requests, transports, files = setup_network(
        monkeypatch, model_type is OpenAIResponsesModel, [None, "six", '{"answer": 6}']
    )
    trace = tmp_path / "rounds.jsonl"
    monkeypatch.setenv("LLM_RECORD_FILE", str(trace))

    async def exercise() -> tuple[str, str]:
        model = build_model(model_type)
        assert isinstance(model, native_type)
        agent = Agent(
            model=model, tools=[double], callback_handler=None, retry_strategy=None
        )
        first = await agent.invoke_async("Double three.")
        repaired = await agent.invoke_async("Return the answer as JSON.")
        return str(first).strip(), str(repaired).strip()

    if explicit_session:
        with trace_session() as recorded_session:
            recorded = asyncio.run(exercise())
        assert recorded_session.request_count == 3
    else:
        recorded = asyncio.run(exercise())
    assert recorded == ("six", '{"answer": 6}')
    assert len(requests) == len(transports) == len(files) == 3
    assert all(transport.closed for transport in transports)
    assert all(handle.closed for handle in files)
    assert all(
        request.headers["authorization"] == "Bearer explicit-key"
        for request in requests
    )
    assert all(request.headers["X-Course-Test"] == "preserved" for request in requests)
    endpoint = "responses" if model_type is OpenAIResponsesModel else "chat/completions"
    assert all(
        str(request.url) == f"https://provider.test/v1/{endpoint}"
        for request in requests
    )
    bodies = [json.loads(request.content) for request in requests]
    assert all(body["provider"] == {"only": ["example"]} for body in bodies)
    assert [json.loads(line)["seq"] for line in trace.read_text().splitlines()] == [
        0,
        1,
        2,
    ]
    assert CLIENT_ARGS == {
        "api_key": "explicit-key",
        "base_url": "https://provider.test/v1",
        "max_retries": 0,
        "timeout": 5.0,
        "default_headers": {"X-Course-Test": "preserved"},
    }

    def no_network(**kwargs: Any) -> httpx.AsyncBaseTransport:
        pytest.fail("Replay constructed a network transport")

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", no_network)
    monkeypatch.delenv("LLM_RECORD_FILE")
    monkeypatch.setenv("LLM_REPLAY_FILE", str(trace))
    monkeypatch.setitem(CLIENT_ARGS, "api_key", None)
    with trace_session() as replayed_session:
        assert asyncio.run(exercise()) == recorded
    assert replayed_session.request_count == 3


@pytest.mark.parametrize(("model_type", "native_type"), MODELS)
def test_live_constructor_preserves_native_arguments(
    model_type: type[OpenAIModel | OpenAIResponsesModel],
    native_type: type[NativeChat | NativeResponses],
) -> None:
    shim = build_model(model_type)
    native = native_type(
        client_args=dict(CLIENT_ARGS),
        model_id="test-model",
        params={"extra_body": {"provider": {"only": ["example"]}}},
    )
    assert shim._resolve_client_args() == native._resolve_client_args()
    assert shim.get_config() == native.get_config()
    shim.update_config(model_id="other-model")
    assert shim.get_config()["model_id"] == "other-model"


def test_custom_clients_preserved_live_and_rejected_when_recording(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def exercise() -> None:
        async with httpx.AsyncClient() as http_client:
            for model_type, _ in MODELS:
                model = model_type(client_args={"http_client": http_client})
                assert model._resolve_client_args()["http_client"] is http_client
        async with openai.AsyncOpenAI(api_key="explicit-key") as client:
            model = OpenAIModel(client=client, model_id="test-model")
            async with model._get_client() as actual:
                assert actual is client
            assert not client.is_closed()
            monkeypatch.setenv("LLM_RECORD_FILE", str(tmp_path / "trace.jsonl"))
            with pytest.raises(CompatConfigError, match="injected client"):
                OpenAIModel(client=client, model_id="test-model")
        async with httpx.AsyncClient() as client:
            for model_type, _ in MODELS:
                with pytest.raises(CompatConfigError, match="injected http_client"):
                    model_type(
                        client_args={"http_client": client}
                    )._resolve_client_args()

    asyncio.run(exercise())


def test_session_rejects_unused_entries_and_preserves_original_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    trace = tmp_path / "trace.jsonl"
    trace.write_text(
        json.dumps({"kind": "chat", "seq": 0, "request": {}, "response": {}}) + "\n"
    )
    monkeypatch.setenv("LLM_REPLAY_FILE", str(trace))
    with (
        pytest.raises(ReplayMismatchError, match="1 unused entries"),
        trace_session() as session,
    ):
        assert session.request_count == 0
    with pytest.raises(ValueError, match="original problem"), trace_session():
        raise ValueError("original problem")


def test_replay_mismatch_exhaustion_and_shared_provider_session(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    trace = tmp_path / "trace.jsonl"
    trace.write_text(
        json.dumps(
            {"kind": "chat", "seq": 0, "request": {"model": "m"}, "response": {}}
        )
        + "\n"
    )
    monkeypatch.setenv("LLM_REPLAY_FILE", str(trace))

    async def exercise() -> None:
        with trace_session() as session:
            first = OpenAIModel()
            second = OpenAIResponsesModel()
            first_args = first._resolve_client_args()
            assert first_args["api_key"] == "replay-mode"
            assert first_args["max_retries"] == 0
            async with first_args["http_client"] as client:
                with pytest.raises(ReplayMismatchError):
                    await client.post(
                        "https://provider.test/v1/responses", json={"model": "wrong"}
                    )
                assert session.request_count == 0
            async with second._resolve_client_args()["http_client"] as client:
                assert (
                    await client.post(
                        "https://provider.test/v1/responses", json={"model": "m"}
                    )
                ).status_code == 200
                assert session.request_count == 1
            async with first._resolve_client_args()["http_client"] as client:
                with pytest.raises(ReplayExhaustedError):
                    await client.post(
                        "https://provider.test/v1/responses", json={"model": "m"}
                    )

    asyncio.run(exercise())


def test_parallel_graph_branches_replay_in_any_completion_order(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def respond(request: httpx.Request) -> httpx.Response:
        name: str = json.loads(request.content)["instructions"]
        if name == "left":
            # The left branch finishes last while recording.
            await asyncio.sleep(0.3)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=response_body(True, f"from {name}"),
        )

    def transport(**kwargs: Any) -> httpx.MockTransport:
        return httpx.MockTransport(respond)

    async def hold(event: BeforeModelCallEvent) -> None:
        await asyncio.sleep(0.3)

    async def exercise(delayed: str | None) -> list[str]:
        builder = GraphBuilder()
        for name in ("entry", "left", "right", "join"):
            agent = Agent(
                name=name,
                model=build_model(OpenAIResponsesModel),
                system_prompt=name,
                callback_handler=None,
            )
            if name == delayed:
                agent.hooks.add_callback(BeforeModelCallEvent, hold)
            builder.add_node(agent, name)
        builder.add_edge("entry", "left")
        builder.add_edge("entry", "right")
        builder.add_edge("left", "join")
        builder.add_edge("right", "join")
        result = await builder.build().invoke_async("task")
        return [str(result.results[name].result).strip() for name in ("left", "join")]

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", transport)
    trace = tmp_path / "graph.jsonl"
    monkeypatch.setenv("LLM_RECORD_FILE", str(trace))
    with trace_session():
        recorded = asyncio.run(exercise(delayed=None))
    assert recorded == ["from left", "from join"]
    assert [
        json.loads(line)["request"]["instructions"]
        for line in trace.read_text().splitlines()
    ] == ["entry", "right", "left", "join"]

    def no_network(**kwargs: Any) -> httpx.AsyncBaseTransport:
        pytest.fail("Replay constructed a network transport")

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", no_network)
    monkeypatch.delenv("LLM_RECORD_FILE")
    monkeypatch.setenv("LLM_REPLAY_FILE", str(trace))
    # Delay the branch recorded first, so replay requests arrive in the other order.
    with trace_session() as replayed_session:
        assert asyncio.run(exercise(delayed="right")) == recorded
    assert replayed_session.request_count == 4


def test_usage_is_readable_when_the_sdk_leaves_the_response_unparsed() -> None:
    from types import SimpleNamespace

    from llm_compat._openrouter import _usage

    raw = {
        "usage": {
            "input_tokens": 20,
            "output_tokens": 10,
            "total_tokens": 30,
            "input_tokens_details": {"cached_tokens": 4},
        }
    }
    usage = _usage(raw)
    assert (usage.input_tokens, usage.output_tokens, usage.total_tokens) == (20, 10, 30)
    assert usage.input_tokens_details.cached_tokens == 4
    parsed = SimpleNamespace(usage=SimpleNamespace(input_tokens=1))
    assert _usage(parsed) is parsed.usage
    assert _usage({}) is None
