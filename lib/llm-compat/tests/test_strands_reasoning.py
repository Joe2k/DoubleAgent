"""Reasoning continuity through the public Strands provider and agent APIs."""

from __future__ import annotations

import asyncio
import gzip
import json
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import httpx._client
import openai
import pytest
from pydantic import BaseModel

pytest.importorskip("strands")

from strands import Agent, tool
from strands.agent.conversation_manager import NullConversationManager
from strands.types.exceptions import MaxTokensReachedException
from strands.types.session import SessionMessage

from llm_compat import AsyncOpenAI, trace_session
from llm_compat.strands import OpenRouterModel


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("LLM_RECORD_FILE", "LLM_REPLAY_FILE", "OPENAI_API_KEY"):
        monkeypatch.delenv(name, raising=False)


@tool
def double(number: int) -> int:
    """Double a number.

    Args:
        number: Number to double.
    """
    return 2 * number


def reasoning(identifier: str, *, encrypted: bool = False) -> dict[str, Any]:
    item: dict[str, Any] = {
        "type": "reasoning",
        "id": identifier,
        "summary": [],
        "status": "completed",
        "provider_metadata": {"keep": [1, {"nested": True}]},
    }
    if encrypted:
        item["encrypted_content"] = f"opaque:{identifier}:not-a-summary"
        item["summary"] = [{"type": "summary_text", "text": "Check the arithmetic."}]
    else:
        item["content"] = [{"type": "reasoning_text", "text": f"Think: {identifier}."}]
        item["format"] = "unknown"
    return item


def message(identifier: str, text: str) -> dict[str, Any]:
    return {
        "id": identifier,
        "type": "message",
        "role": "assistant",
        "status": "completed",
        "content": [{"type": "output_text", "text": text, "annotations": []}],
    }


def function_call(identifier: str, number: int) -> dict[str, Any]:
    return {
        "id": f"fc_{identifier}",
        "type": "function_call",
        "call_id": identifier,
        "name": "double",
        "arguments": f'{{ "number" : {number} }}',
        "status": "completed",
    }


def response_events(
    output: list[dict[str, Any]],
    *,
    completed_output: bool = True,
    reverse_done: bool = False,
    terminal: str | None = "completed",
) -> bytes:
    events: list[dict[str, Any]] = []
    for index, item in enumerate(output):
        events.append(
            {"type": "response.output_item.added", "output_index": index, "item": item}
        )
        if item["type"] == "function_call":
            events.append(
                {
                    "type": "response.function_call_arguments.done",
                    "item_id": item["id"],
                    "output_index": index,
                    "arguments": item["arguments"],
                }
            )
        elif item["type"] == "reasoning":
            for part in item.get("content", []):
                events.append(
                    {"type": "response.reasoning_text.delta", "delta": part["text"]}
                )
            for part in item["summary"]:
                events.append(
                    {
                        "type": "response.reasoning_summary_text.delta",
                        "delta": part["text"],
                    }
                )
        elif item["type"] == "message":
            for part in item["content"]:
                events.append(
                    {"type": "response.output_text.delta", "delta": part["text"]}
                )
    indexed_items = list(enumerate(output))
    if reverse_done:
        indexed_items.reverse()
    events.extend(
        {"type": "response.output_item.done", "output_index": index, "item": item}
        for index, item in indexed_items
    )
    if terminal is not None:
        response: dict[str, Any] = {
            "id": "resp_test",
            "status": terminal,
            "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
        }
        if completed_output:
            response["output"] = output
        if terminal == "failed":
            response["error"] = {"code": "server_error", "message": "Synthetic failure"}
        events.append({"type": f"response.{terminal}", "response": response})
    return "".join(f"data: {json.dumps(event)}\r\n\r\n" for event in events).encode()


class ByteChunks(httpx.AsyncByteStream):
    """Exercise a real streaming body with arbitrary transport chunk boundaries."""

    def __init__(self, data: bytes, chunk_size: int = 7) -> None:
        self.data = data
        self.chunk_size = chunk_size
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for start in range(0, len(self.data), self.chunk_size):
            await asyncio.sleep(0)
            yield self.data[start : start + self.chunk_size]

    async def aclose(self) -> None:
        self.closed = True


def network(
    monkeypatch: pytest.MonkeyPatch,
    respond: Callable[[dict[str, Any], int], httpx.Response],
) -> list[dict[str, Any]]:
    requests: list[dict[str, Any]] = []

    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        requests.append(body)
        return respond(body, len(requests) - 1)

    def transport(**kwargs: Any) -> httpx.MockTransport:
        return httpx.MockTransport(handle)

    # The aliases cover both the shim's trace transport and native HTTPX defaults.
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", transport)
    monkeypatch.setattr(httpx._client, "AsyncHTTPTransport", transport)
    return requests


def streamed(data: bytes, *, compressed: bool = False) -> httpx.Response:
    headers = {"content-type": "text/event-stream"}
    if compressed:
        data = gzip.compress(data)
        headers["content-encoding"] = "gzip"
        headers["content-length"] = str(len(data))
    return httpx.Response(200, headers=headers, stream=ByteChunks(data))


def model(
    client_class: type[openai.AsyncOpenAI] = openai.AsyncOpenAI,
) -> OpenRouterModel:
    return OpenRouterModel(
        client_class=client_class,
        model_id="test-model",
        client_args={
            "api_key": "test-key",
            "base_url": "https://provider.test/v1",
            "max_retries": 0,
        },
        stateful=False,
    )


def agent(provider: OpenRouterModel | None = None) -> Agent:
    return Agent(
        model=provider or model(),
        tools=[double],
        conversation_manager=NullConversationManager(),
        callback_handler=None,
        retry_strategy=None,
    )


@pytest.mark.parametrize("record", [False, True])
def test_complete_output_preserved_across_tool_rounds_and_json_repair(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    record: bool,
) -> None:
    outputs = [
        [
            reasoning("rs_first"),
            function_call("call_first", 3),
            reasoning("rs_encrypted", encrypted=True),
            message("msg_working", "Working."),
        ],
        [reasoning("rs_second"), function_call("call_second", 6)],
        [reasoning("rs_answer", encrypted=True), message("msg_answer", "twelve")],
        [reasoning("rs_repair"), message("msg_repair", '{"answer":12}')],
    ]
    requests = network(
        monkeypatch,
        lambda _body, index: streamed(response_events(outputs[index])),
    )

    async def exercise(client_class: type[openai.AsyncOpenAI]) -> None:
        assistant = agent(model(client_class))
        assert (
            str(
                await assistant.invoke_async("Double three, then double the result.")
            ).strip()
            == "twelve"
        )
        assert (
            str(await assistant.invoke_async("Return the answer as JSON.")).strip()
            == '{"answer":12}'
        )

    trace = tmp_path / "reasoning.jsonl"
    if record:
        monkeypatch.setenv("LLM_RECORD_FILE", str(trace))
        with trace_session() as recording:
            asyncio.run(exercise(AsyncOpenAI))
        assert recording.request_count == 4
    else:
        asyncio.run(exercise(openai.AsyncOpenAI))
    assert len(requests) == 4
    assert all(request["store"] is False for request in requests)
    assert all("include" not in request for request in requests)
    first_input = requests[0]["input"]
    assert (
        requests[1]["input"][: len(first_input) + len(outputs[0])]
        == first_input + outputs[0]
    )
    assert requests[1]["input"][-1] == {
        "type": "function_call_output",
        "call_id": "call_first",
        "output": "6",
    }
    assert requests[2]["input"][:-1] == requests[1]["input"] + outputs[1]
    assert requests[2]["input"][-1]["call_id"] == "call_second"
    assert requests[3]["input"][:-1] == requests[2]["input"] + outputs[2]
    assert requests[3]["input"][-1] == {
        "role": "user",
        "content": [{"type": "input_text", "text": "Return the answer as JSON."}],
    }

    if record:
        entries = [json.loads(line) for line in trace.read_text().splitlines()]
        assert [entry["seq"] for entry in entries] == [0, 1, 2, 3]
        monkeypatch.delenv("LLM_RECORD_FILE")
        monkeypatch.setenv("LLM_REPLAY_FILE", str(trace))

        def no_network(**kwargs: Any) -> httpx.AsyncBaseTransport:
            pytest.fail("Replay constructed a network transport")

        monkeypatch.setattr(httpx, "AsyncHTTPTransport", no_network)
        monkeypatch.setattr(httpx._client, "AsyncHTTPTransport", no_network)
        with trace_session() as replaying:
            asyncio.run(exercise(AsyncOpenAI))
        assert replaying.request_count == 4
        assert len(requests) == 4


@pytest.mark.parametrize("compressed", [False, True])
def test_completed_items_fallback_preserves_order_across_transport_chunks(
    monkeypatch: pytest.MonkeyPatch, compressed: bool
) -> None:
    first = [
        reasoning("rs_first"),
        message("msg_first", "First."),
        reasoning("rs_last", encrypted=True),
    ]
    requests = network(
        monkeypatch,
        lambda _body, index: streamed(
            response_events(first, completed_output=False, reverse_done=True)
            if index == 0
            else response_events([message("msg_second", "Second.")]),
            compressed=compressed,
        ),
    )

    async def exercise() -> None:
        assistant = agent()
        await assistant.invoke_async("First question.")
        await assistant.invoke_async("Second question.")

    asyncio.run(exercise())
    assert requests[1]["input"][1:-1] == first


def test_completed_output_is_authoritative_over_item_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = [reasoning("rs_final", encrypted=True), message("msg_first", "First.")]
    first[0]["summary"] = []  # Opaque continuation can arrive without any text delta.
    data = response_events(first)
    # A completed response can supply reasoning metadata absent from item events.
    events = [
        json.loads(block.removeprefix("data: "))
        for block in data.decode().split("\r\n\r\n")
        if block
    ]
    for event in events:
        if "item" in event:
            event["item"].pop("encrypted_content", None)
    data = "".join(f"data: {json.dumps(event)}\n\n" for event in events).encode()
    requests = network(
        monkeypatch,
        lambda _body, index: streamed(
            data if index == 0 else response_events([message("msg_second", "Second.")])
        ),
    )

    async def exercise() -> None:
        assistant = agent()
        await assistant.invoke_async("First.")
        await assistant.invoke_async("Second.")

    asyncio.run(exercise())
    assert requests[1]["input"][1:-1] == first


def test_session_roundtrip_and_trimmed_history_do_not_resurrect_reasoning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = [
        reasoning("rs_saved", encrypted=True),
        message("msg_saved", "Saved answer."),
    ]
    requests = network(
        monkeypatch,
        lambda _body, index: streamed(
            response_events(first if index == 0 else [message(f"msg_{index}", "Done.")])
        ),
    )

    async def exercise() -> None:
        shared_model = model()
        original = agent(shared_model)
        await original.invoke_async("Remember this answer.")
        restored = agent(shared_model)
        restored.messages[:] = [
            SessionMessage.from_dict(
                json.loads(
                    json.dumps(SessionMessage.from_message(item, index).to_dict())
                )
            ).to_message()
            for index, item in enumerate(original.messages)
        ]
        await restored.invoke_async("Use the previous answer.")
        restored.messages.clear()
        await restored.invoke_async("A new conversation.")

    asyncio.run(exercise())
    assert requests[1]["input"][1:-1] == first
    assert requests[2]["input"] == [
        {
            "role": "user",
            "content": [{"type": "input_text", "text": "A new conversation."}],
        }
    ]


def test_concurrent_agents_sharing_one_model_keep_reasoning_separate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outputs = {
        name: [reasoning(f"rs_{name}", encrypted=True), message(f"msg_{name}", name)]
        for name in ("Alpha", "Beta")
    }

    def respond(body: dict[str, Any], _index: int) -> httpx.Response:
        name = body["input"][0]["content"][0]["text"]
        return streamed(response_events(outputs[name]))

    requests = network(monkeypatch, respond)

    async def exercise() -> None:
        shared_model = model()

        async def conversation(name: str) -> None:
            assistant = agent(shared_model)
            await assistant.invoke_async(name)
            await assistant.invoke_async("Continue.")

        await asyncio.gather(conversation("Alpha"), conversation("Beta"))

    asyncio.run(exercise())
    for request in requests:
        if len(request["input"]) > 1:
            name = request["input"][0]["content"][0]["text"]
            assert request["input"][1:-1] == outputs[name]


@pytest.mark.parametrize("terminal", [None, "failed"])
def test_unfinished_response_does_not_preserve_reasoning(
    monkeypatch: pytest.MonkeyPatch, terminal: str | None
) -> None:
    first = [reasoning("rs_unfinished"), message("msg_unfinished", "Partial.")]
    requests = network(
        monkeypatch,
        lambda _body, index: streamed(
            response_events(first, terminal=terminal)
            if index == 0
            else response_events([message("msg_ok", "Done.")])
        ),
    )

    async def exercise() -> None:
        assistant = agent()
        expected = (
            "Synthetic failure"
            if terminal == "failed"
            else "OpenRouter response stream ended before completion"
        )
        with pytest.raises(RuntimeError, match=expected):
            await assistant.invoke_async("First.")
        await assistant.invoke_async("Continue.")

    asyncio.run(exercise())
    assert not any(item.get("type") == "reasoning" for item in requests[1]["input"])


def test_vanilla_client_ignores_trace_environment_and_preserves_plain_outputs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    trace = tmp_path / "must-not-be-written.jsonl"
    monkeypatch.setenv("LLM_RECORD_FILE", str(trace))
    monkeypatch.setenv("LLM_REPLAY_FILE", str(tmp_path / "does-not-exist.jsonl"))
    outputs = [[message("msg_first", "First.")], [message("msg_second", "Second.")]]
    requests = network(
        monkeypatch,
        lambda _body, index: streamed(response_events(outputs[index])),
    )

    async def exercise() -> None:
        assistant = agent(model(openai.AsyncOpenAI))
        assert str(await assistant.invoke_async("First question.")).strip() == "First."
        assert (
            str(await assistant.invoke_async("Second question.")).strip() == "Second."
        )

    asyncio.run(exercise())
    assert requests[1]["input"][1:-1] == outputs[0]
    assert not trace.exists()


@pytest.mark.parametrize("fail", [False, True])
def test_stream_and_injected_client_close_on_early_exit_or_failure(
    monkeypatch: pytest.MonkeyPatch,
    fail: bool,
) -> None:
    body = ByteChunks(
        response_events(
            [reasoning("rs_closing"), message("msg_closing", "Closing.")],
            terminal="failed" if fail else "completed",
        )
    )
    network(
        monkeypatch,
        lambda _body, _index: httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=body
        ),
    )
    clients: list[openai.AsyncOpenAI] = []

    class ObservedClient(openai.AsyncOpenAI):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(**kwargs)
            clients.append(self)

    async def exercise() -> None:
        events = model(ObservedClient).stream(
            [{"role": "user", "content": [{"text": "Start."}]}]
        )
        try:
            if fail:
                with pytest.raises(RuntimeError, match="Synthetic failure"):
                    async for _event in events:
                        pass
            else:
                await anext(events)
                await anext(events)
        finally:
            await events.aclose()

    asyncio.run(exercise())
    assert len(clients) == 1
    assert clients[0].is_closed()
    assert body.closed


def test_structured_output_uses_injected_record_replay_client(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Answer(BaseModel):
        answer: int

    def respond(_body: dict[str, Any], _index: int) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "resp_structured",
                "object": "response",
                "created_at": 0,
                "model": "test-model",
                "status": "completed",
                "output": [message("msg_structured", '{"answer":12}')],
            },
        )

    requests = network(monkeypatch, respond)
    trace = tmp_path / "structured.jsonl"
    monkeypatch.setenv("LLM_RECORD_FILE", str(trace))

    async def exercise() -> None:
        outputs = [
            item
            async for item in model(AsyncOpenAI).structured_output(
                Answer, [{"role": "user", "content": [{"text": "Return twelve."}]}]
            )
        ]
        assert outputs == [{"output": Answer(answer=12)}]

    with trace_session() as recording:
        asyncio.run(exercise())
    assert recording.request_count == 1
    assert len(requests) == 1
    assert requests[0]["text"]["format"]["type"] == "json_schema"
    assert "stream" not in requests[0]
    monkeypatch.delenv("LLM_RECORD_FILE")
    monkeypatch.setenv("LLM_REPLAY_FILE", str(trace))
    with trace_session() as replaying:
        asyncio.run(exercise())
    assert replaying.request_count == 1
    assert len(requests) == 1


def test_token_counting_stays_local_without_constructing_a_client() -> None:
    class UnusedClient(openai.AsyncOpenAI):
        def __init__(self, **kwargs: Any) -> None:
            pytest.fail("Token estimation attempted to construct an API client")

    provider = model(UnusedClient)
    provider.update_config(use_native_token_count=True)
    count = asyncio.run(
        provider.count_tokens(
            [{"role": "user", "content": [{"text": "Count these tokens locally."}]}]
        )
    )
    assert count > 0


def test_eof_with_accumulated_tool_call_never_executes_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executions: list[int] = []

    @tool
    def counted(number: int) -> int:
        """Record a call and double its number.

        Args:
            number: Number to double.
        """
        executions.append(number)
        return number * 2

    call = function_call("call_unfinished", 3)
    call["name"] = "counted"
    requests = network(
        monkeypatch,
        lambda _body, index: streamed(
            response_events([reasoning("rs_unfinished"), call], terminal=None)
            if index == 0
            else response_events(
                [message("msg_unexpected", "Unexpected continuation.")]
            )
        ),
    )

    async def exercise() -> None:
        assistant = Agent(
            model=model(),
            tools=[counted],
            callback_handler=None,
            retry_strategy=None,
        )
        with pytest.raises(
            RuntimeError,
            match="OpenRouter response stream ended before completion",
        ):
            await assistant.invoke_async("Double three.")

    asyncio.run(exercise())
    assert executions == []
    assert len(requests) == 1


def test_completed_tool_arguments_override_earlier_streamed_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    earlier = [reasoning("rs_tool"), function_call("call_authoritative", 3)]
    completed = [reasoning("rs_tool"), function_call("call_authoritative", 7)]
    events = [
        json.loads(block.removeprefix("data: "))
        for block in response_events(earlier).decode().split("\r\n\r\n")
        if block
    ]
    events[-1]["response"]["output"] = completed
    data = "".join(f"data: {json.dumps(event)}\n\n" for event in events).encode()
    requests = network(
        monkeypatch,
        lambda _body, index: streamed(
            data
            if index == 0
            else response_events([message("msg_answer", "Fourteen.")])
        ),
    )

    async def exercise() -> None:
        assistant = agent()
        assert (
            str(await assistant.invoke_async("Double the number.")).strip()
            == "Fourteen."
        )

    asyncio.run(exercise())
    assert requests[1]["input"][1:-1] == completed
    assert requests[1]["input"][-1] == {
        "type": "function_call_output",
        "call_id": "call_authoritative",
        "output": "14",
    }


def test_incomplete_response_reports_max_tokens_without_executing_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executions: list[int] = []

    @tool
    def counted_incomplete(number: int) -> int:
        """Record a call and double its number.

        Args:
            number: Number to double.
        """
        executions.append(number)
        return number * 2

    call = function_call("call_incomplete", 3)
    call["name"] = "counted_incomplete"
    partial = [reasoning("rs_incomplete"), call, message("msg_partial", "Partial.")]
    requests = network(
        monkeypatch,
        lambda _body, index: streamed(
            response_events(partial, terminal="incomplete")
            if index == 0
            else response_events([message("msg_done", "Done.")])
        ),
    )

    async def exercise() -> None:
        assistant = Agent(
            model=model(),
            tools=[counted_incomplete],
            callback_handler=None,
            retry_strategy=None,
        )
        with pytest.raises(MaxTokensReachedException):
            await assistant.invoke_async("Double three.")
        assert executions == []
        assert len(requests) == 1
        assert str(await assistant.invoke_async("Continue.")).strip() == "Done."

    asyncio.run(exercise())
    assert executions == []
    assert not any(
        item.get("type") in ("reasoning", "function_call", "function_call_output")
        for item in requests[1]["input"]
    )
