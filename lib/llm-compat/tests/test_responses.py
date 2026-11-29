from __future__ import annotations

import asyncio
import json
from collections import deque
from pathlib import Path
from typing import Any

import httpx
import pytest

from llm_compat import AsyncOpenAI, OpenAI
from llm_compat._recorder import AsyncRecordingTransport, RecordingTransport
from llm_compat._trace import AnyEntry, ChatEntry, StreamEntry, deserialize_entry

RESPONSE_BODY: dict[str, Any] = {
    "id": "resp-test",
    "object": "response",
    "created_at": 1.0,
    "model": "m",
    "status": "completed",
    "parallel_tool_calls": True,
    "tool_choice": "auto",
    "tools": [],
    "output": [
        {
            "id": "msg-test",
            "type": "message",
            "status": "completed",
            "role": "assistant",
            "content": [
                {
                    "type": "output_text",
                    "text": "hello",
                    "annotations": [],
                }
            ],
        }
    ],
}

RESPONSES_SSE_BODY = (
    'data: {"type":"response.output_text.delta","item_id":"msg-test",'
    '"output_index":0,"content_index":0,"delta":"hel","logprobs":[],'
    '"sequence_number":1}\n\n'
    'data: {"type":"response.output_text.delta","item_id":"msg-test",'
    '"output_index":0,"content_index":0,"delta":"lo","logprobs":[],'
    '"sequence_number":2}\n\n'
    "data: [DONE]\n\n"
)


def _enable_recording(monkeypatch: pytest.MonkeyPatch, trace_path: Path) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    monkeypatch.setenv("LLM_RECORD_FILE", str(trace_path))
    monkeypatch.delenv("LLM_REPLAY_FILE", raising=False)


def _enable_replay(monkeypatch: pytest.MonkeyPatch, trace_path: Path) -> None:
    monkeypatch.delenv("LLM_RECORD_FILE", raising=False)
    monkeypatch.setenv("LLM_REPLAY_FILE", str(trace_path))


@pytest.mark.parametrize("asynchronous", [False, True])
def test_explicit_native_client_keywords_record_and_replay(
    asynchronous: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=RESPONSE_BODY)

    monkeypatch.setattr(httpx, "HTTPTransport", lambda: httpx.MockTransport(handler))
    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda: httpx.MockTransport(handler)
    )
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    trace_path = tmp_path / "explicit.jsonl"
    monkeypatch.setenv("LLM_RECORD_FILE", str(trace_path))
    monkeypatch.delenv("LLM_REPLAY_FILE", raising=False)
    kwargs: dict[str, Any] = {
        "api_key": "explicit-key",
        "base_url": "https://custom-provider.test/v1",
        "max_retries": 0,
        "timeout": 5.0,
    }

    async def async_request() -> str:
        async with AsyncOpenAI(**kwargs) as client:
            result = await client.responses.create(model="m", input="Hi.")
            transport = client._client._transport
        assert client.is_closed()
        if isinstance(transport, AsyncRecordingTransport):
            assert transport._trace_file.closed
        return result.output_text

    def request() -> str:
        if asynchronous:
            return asyncio.run(async_request())
        with OpenAI(**kwargs) as client:
            result = client.responses.create(model="m", input="Hi.")
            transport = client._client._transport
        assert client.is_closed()
        if isinstance(transport, RecordingTransport):
            assert transport._trace_file.closed
        return result.output_text

    assert request() == "hello"
    assert len(requests) == 1
    assert str(requests[0].url) == "https://custom-provider.test/v1/responses"
    assert requests[0].headers["authorization"] == "Bearer explicit-key"
    _enable_replay(monkeypatch, trace_path)
    kwargs["api_key"] = None
    assert request() == "hello"
    assert len(requests) == 1


def test_legacy_list_replay_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LLM_RECORD_FILE", raising=False)
    monkeypatch.setenv("LLM_REPLAY_FILE", "/this/path/is/not/read.jsonl")
    entries = [
        ChatEntry(seq=0, request={"model": "m", "input": "Hi."}, response=RESPONSE_BODY)
    ]
    with OpenAI(_replay_entries=entries) as client:
        assert client.responses.create(model="m", input="Hi.").output_text == "hello"


def test_sync_responses_records_and_replays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/responses"
        request_body: dict[str, Any] = json.loads(request.content)
        requests.append(request_body)
        return httpx.Response(200, json=RESPONSE_BODY, request=request)

    monkeypatch.setattr(
        httpx,
        "HTTPTransport",
        lambda: httpx.MockTransport(handler),
    )
    trace_path = tmp_path / "responses.jsonl"
    _enable_recording(monkeypatch, trace_path)

    with OpenAI() as client:
        recorded = client.responses.create(model="m", input="Say hello.")

    assert recorded.output_text == "hello"
    assert requests == [{"input": "Say hello.", "model": "m"}]
    entry = deserialize_entry(trace_path.read_text().strip())
    assert isinstance(entry, ChatEntry)
    assert entry.request == requests[0]
    assert entry.response == RESPONSE_BODY

    _enable_replay(monkeypatch, trace_path)
    with OpenAI() as client:
        replayed = client.responses.create(model="m", input="Say hello.")

    assert replayed.output_text == "hello"
    assert len(requests) == 1


def test_async_responses_records_and_replays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/responses"
        request_body: dict[str, Any] = json.loads(request.content)
        requests.append(request_body)
        return httpx.Response(200, json=RESPONSE_BODY, request=request)

    monkeypatch.setattr(
        httpx,
        "AsyncHTTPTransport",
        lambda: httpx.MockTransport(handler),
    )
    trace_path = tmp_path / "responses.jsonl"
    _enable_recording(monkeypatch, trace_path)

    async def exercise() -> tuple[str, str]:
        async with AsyncOpenAI(timeout=1.0) as client:
            client._platform = "Linux"
            recorded = await client.responses.create(model="m", input="Say hello.")

        _enable_replay(monkeypatch, trace_path)
        async with AsyncOpenAI(timeout=1.0) as client:
            client._platform = "Linux"
            replayed = await client.responses.create(model="m", input="Say hello.")
        return recorded.output_text, replayed.output_text

    assert asyncio.run(exercise()) == ("hello", "hello")

    assert requests == [{"input": "Say hello.", "model": "m"}]
    entry = deserialize_entry(trace_path.read_text().strip())
    assert isinstance(entry, ChatEntry)
    assert entry.request == requests[0]
    assert entry.response == RESPONSE_BODY


def test_sync_streaming_responses_records_and_replays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/responses"
        request_body: dict[str, Any] = json.loads(request.content)
        requests.append(request_body)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=RESPONSES_SSE_BODY,
            request=request,
        )

    monkeypatch.setattr(
        httpx,
        "HTTPTransport",
        lambda: httpx.MockTransport(handler),
    )
    trace_path = tmp_path / "responses-stream.jsonl"
    _enable_recording(monkeypatch, trace_path)

    with OpenAI() as client:
        stream = client.responses.create(model="m", input="Say hello.", stream=True)
        recorded_parts = [
            event.delta
            for event in stream
            if event.type == "response.output_text.delta"
        ]

    assert "".join(recorded_parts) == "hello"
    assert requests == [{"input": "Say hello.", "model": "m", "stream": True}]
    entry = deserialize_entry(trace_path.read_text().strip())
    assert isinstance(entry, StreamEntry)
    assert entry.request == requests[0]
    assert entry.body == RESPONSES_SSE_BODY

    _enable_replay(monkeypatch, trace_path)
    with OpenAI() as client:
        stream = client.responses.create(model="m", input="Say hello.", stream=True)
        replayed_parts = [
            event.delta
            for event in stream
            if event.type == "response.output_text.delta"
        ]

    assert "".join(replayed_parts) == "hello"
    assert len(requests) == 1


def test_async_streaming_responses_records_and_replays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/responses"
        request_body: dict[str, Any] = json.loads(request.content)
        requests.append(request_body)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=RESPONSES_SSE_BODY,
            request=request,
        )

    monkeypatch.setattr(
        httpx,
        "AsyncHTTPTransport",
        lambda: httpx.MockTransport(handler),
    )
    trace_path = tmp_path / "responses-stream.jsonl"
    _enable_recording(monkeypatch, trace_path)

    async def collect_stream() -> list[str]:
        parts: list[str] = []
        async with AsyncOpenAI(timeout=1.0) as client:
            client._platform = "Linux"
            stream = await client.responses.create(
                model="m", input="Say hello.", stream=True
            )
            async for event in stream:
                if event.type == "response.output_text.delta":
                    parts.append(event.delta)
        return parts

    recorded_parts = asyncio.run(collect_stream())
    assert "".join(recorded_parts) == "hello"
    assert requests == [{"input": "Say hello.", "model": "m", "stream": True}]
    entry = deserialize_entry(trace_path.read_text().strip())
    assert isinstance(entry, StreamEntry)
    assert entry.request == requests[0]
    assert entry.body == RESPONSES_SSE_BODY

    _enable_replay(monkeypatch, trace_path)
    replayed_parts = asyncio.run(collect_stream())

    assert "".join(replayed_parts) == "hello"
    assert len(requests) == 1


def test_sync_replay_consumes_shared_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable_replay(monkeypatch, tmp_path / "unused.jsonl")
    entries: deque[AnyEntry] = deque(
        ChatEntry(i, {"model": "m", "input": "Say hello."}, RESPONSE_BODY)
        for i in range(2)
    )
    with OpenAI(_replay_entries=entries) as client:
        assert (
            client.responses.create(model="m", input="Say hello.").output_text
            == "hello"
        )
        assert len(entries) == 1
        assert (
            client.responses.create(model="m", input="Say hello.").output_text
            == "hello"
        )
        assert not entries
