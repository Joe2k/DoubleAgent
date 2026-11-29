from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from llm_compat import OpenAI
from llm_compat._errors import ReplayMismatchError
from llm_compat._recorder import AsyncRecordingTransport, RecordingTransport
from llm_compat._replayer import AsyncReplayTransport, ReplayTransport
from llm_compat._trace import (
    ChatEntry,
    ErrorEntry,
    StreamEntry,
    deserialize_entry,
    serialize_entry,
)

SSE_BODY = (
    'data: {"id":"chatcmpl-test","object":"chat.completion.chunk",'
    '"created":1,"model":"m","choices":[{"index":0,"delta":{"role":"assistant"},'
    '"finish_reason":null}]}\n\n'
    'data: {"id":"chatcmpl-test","object":"chat.completion.chunk",'
    '"created":1,"model":"m","choices":[{"index":0,"delta":{"content":"hel"},'
    '"finish_reason":null}]}\n\n'
    'data: {"id":"chatcmpl-test","object":"chat.completion.chunk",'
    '"created":1,"model":"m","choices":[{"index":0,"delta":{"content":"lo"},'
    '"finish_reason":null}]}\n\n'
    'data: {"id":"chatcmpl-test","object":"chat.completion.chunk",'
    '"created":1,"model":"m","choices":[{"index":0,"delta":{},'
    '"finish_reason":"stop"}]}\n\n'
    "data: [DONE]\n\n"
)


def test_chat_entry_round_trip() -> None:
    entry = ChatEntry(
        seq=0,
        request={"model": "m", "messages": [{"role": "user", "content": "hi"}]},
        response={"id": "r1", "choices": [{"message": {"content": "hello"}}]},
    )
    line = serialize_entry(entry)
    restored = deserialize_entry(line)
    assert isinstance(restored, ChatEntry)
    assert restored.seq == 0
    assert restored.request["model"] == "m"
    assert restored.response["id"] == "r1"


def test_error_entry_round_trip() -> None:
    entry = ErrorEntry(
        seq=1,
        request={"model": "m", "messages": []},
        status_code=429,
        response={"error": {"message": "rate limit", "type": "rate_limit_error"}},
    )
    line = serialize_entry(entry)
    restored = deserialize_entry(line)
    assert isinstance(restored, ErrorEntry)
    assert restored.status_code == 429
    assert restored.response["error"]["type"] == "rate_limit_error"


def test_stream_entry_round_trip() -> None:
    entry = StreamEntry(
        seq=2,
        request={"model": "m", "messages": [], "stream": True},
        body=SSE_BODY,
    )
    line = serialize_entry(entry)
    restored = deserialize_entry(line)
    assert isinstance(restored, StreamEntry)
    assert restored.seq == 2
    assert restored.request["stream"] is True
    assert restored.body == SSE_BODY


def test_recording_transport_records_stream_entry(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={"content-type": "text/event-stream"},
            content=SSE_BODY.encode(),
            request=request,
        )

    trace_path = tmp_path / "trace.jsonl"
    with trace_path.open("a") as trace_file:
        transport = RecordingTransport(httpx.MockTransport(handler), trace_file)
        with httpx.Client(transport=transport) as client:
            response = client.post(
                "https://example.test/chat/completions",
                json={"model": "m", "messages": [], "stream": True},
            )

    assert response.text == SSE_BODY
    entry = deserialize_entry(trace_path.read_text().strip())
    assert isinstance(entry, StreamEntry)
    assert entry.body == SSE_BODY


def test_async_recording_transport_records_stream_entry(tmp_path: Path) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={"content-type": "text/event-stream"},
            content=SSE_BODY.encode(),
            request=request,
        )

    async def run_request() -> httpx.Response:
        trace_path = tmp_path / "trace.jsonl"
        with trace_path.open("a") as trace_file:
            transport = AsyncRecordingTransport(
                httpx.MockTransport(handler),
                trace_file,
            )
            async with httpx.AsyncClient(transport=transport) as client:
                return await client.post(
                    "https://example.test/chat/completions",
                    json={"model": "m", "messages": [], "stream": True},
                )

    response = asyncio.run(run_request())
    assert response.text == SSE_BODY
    entry = deserialize_entry((tmp_path / "trace.jsonl").read_text().strip())
    assert isinstance(entry, StreamEntry)
    assert entry.body == SSE_BODY


def test_replay_transport_serves_stream_entry() -> None:
    request_body: dict[str, Any] = {"model": "m", "messages": [], "stream": True}
    transport = ReplayTransport(
        [StreamEntry(seq=0, request=request_body, body=SSE_BODY)]
    )
    with httpx.Client(transport=transport) as client:
        response = client.post(
            "https://example.test/chat/completions",
            json=request_body,
        )

    assert response.headers["content-type"] == "text/event-stream"
    assert response.text == SSE_BODY


def test_replay_transport_rejects_mismatched_request() -> None:
    request_body: dict[str, Any] = {
        "model": "m",
        "messages": [],
        "stream": False,
    }
    transport = ReplayTransport(
        [ChatEntry(seq=0, request=request_body, response={"id": "r1", "choices": []})]
    )
    with httpx.Client(transport=transport) as client:
        with pytest.raises(ReplayMismatchError, match="request body does not match"):
            client.post(
                "https://example.test/chat/completions",
                json={"model": "m", "messages": [{"role": "user", "content": "bad"}]},
            )

        response = client.post(
            "https://example.test/chat/completions",
            json=request_body,
        )

    assert response.status_code == 200
    assert json.loads(response.text)["id"] == "r1"


def test_async_replay_transport_rejects_mismatched_request() -> None:
    request_body: dict[str, Any] = {
        "model": "m",
        "messages": [],
        "stream": False,
    }
    transport = AsyncReplayTransport(
        [ChatEntry(seq=0, request=request_body, response={"id": "r1", "choices": []})]
    )

    async def run_requests() -> None:
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(
                ReplayMismatchError, match="request body does not match"
            ):
                await client.post(
                    "https://example.test/chat/completions",
                    json={
                        "model": "m",
                        "messages": [{"role": "user", "content": "bad"}],
                    },
                )
            response = await client.post(
                "https://example.test/chat/completions",
                json=request_body,
            )
            assert response.status_code == 200
            assert response.json()["id"] == "r1"

    asyncio.run(run_requests())


def test_openai_client_consumes_replayed_stream(
    tmp_path: Path, monkeypatch: Any
) -> None:
    trace_path = tmp_path / "trace.jsonl"
    entry = StreamEntry(
        seq=0,
        request={
            "model": "m",
            "messages": [{"role": "user", "content": "Say hello."}],
            "stream": True,
        },
        body=SSE_BODY,
    )
    trace_path.write_text(serialize_entry(entry) + "\n")
    monkeypatch.setenv("LLM_REPLAY_FILE", str(trace_path))
    monkeypatch.delenv("LLM_RECORD_FILE", raising=False)

    client = OpenAI()
    stream = client.chat.completions.create(
        model="m",
        messages=[{"role": "user", "content": "Say hello."}],
        stream=True,
    )

    parts: list[str] = []
    for chunk in stream:
        content = chunk.choices[0].delta.content
        if content is not None:
            parts.append(content)

    assert "".join(parts) == "hello"


def test_replay_transport_serves_requests_in_any_order() -> None:
    first: dict[str, Any] = {"model": "m", "input": "first"}
    second: dict[str, Any] = {"model": "m", "input": "second"}
    transport = ReplayTransport(
        [
            ChatEntry(seq=0, request=first, response={"id": "r1"}),
            ChatEntry(seq=1, request=second, response={"id": "r2"}),
        ]
    )
    with httpx.Client(transport=transport) as client:
        url = "https://example.test/responses"
        assert client.post(url, json=second).json()["id"] == "r2"
        assert client.post(url, json=first).json()["id"] == "r1"


def test_replay_transport_serves_identical_requests_in_recorded_order() -> None:
    request_body: dict[str, Any] = {"model": "m", "input": "sample"}
    transport = AsyncReplayTransport(
        [
            ChatEntry(seq=0, request=request_body, response={"id": "r1"}),
            ChatEntry(seq=1, request=request_body, response={"id": "r2"}),
        ]
    )

    async def run_requests() -> list[str]:
        async with httpx.AsyncClient(transport=transport) as client:
            url = "https://example.test/responses"
            return [
                (await client.post(url, json=request_body)).json()["id"]
                for _ in range(2)
            ]

    assert asyncio.run(run_requests()) == ["r1", "r2"]
