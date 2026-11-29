from __future__ import annotations

import asyncio
import json
import threading
from collections import deque
from collections.abc import Iterator
from typing import Any

import httpx

from ._errors import ReplayExhaustedError, ReplayMismatchError
from ._trace import AnyEntry, ChatEntry, StreamEntry, load_trace


class _SingleChunkStream(httpx.SyncByteStream):
    def __init__(self, content: bytes) -> None:
        self._content = content

    def __iter__(self) -> Iterator[bytes]:
        yield self._content

    def close(self) -> None:
        return None


class _AsyncSingleChunkStream(httpx.AsyncByteStream):
    def __init__(self, body: str) -> None:
        self._chunks = [
            f"{event}\n\n".encode() for event in body.split("\n\n") if event
        ]
        self._index = 0

    def __aiter__(self) -> _AsyncSingleChunkStream:
        return self

    async def __anext__(self) -> bytes:
        await asyncio.sleep(0)
        if self._index >= len(self._chunks):
            raise StopAsyncIteration
        chunk = self._chunks[self._index]
        self._index += 1
        return chunk

    async def aclose(self) -> None:
        await asyncio.sleep(0)


def _decode_request_body(request: httpx.Request) -> dict[str, Any]:
    content = request.content
    if not content:
        return {}
    if isinstance(content, str):
        raw_body = content.encode()
    elif isinstance(content, (bytes, bytearray)):
        raw_body = bytes(content)
    else:
        raw_body = bytes(content)
    try:
        decoded = json.loads(raw_body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ReplayMismatchError(f"request content is not JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise ReplayMismatchError("request content must be a JSON object")
    return decoded


# One queue can be shared by many transports: a trace session gives every client
# the same deque, and synchronous tools may call models from worker threads.
_QUEUE_LOCK = threading.Lock()


def _take_entry(queue: deque[AnyEntry], request: httpx.Request) -> AnyEntry:
    """Remove and return the earliest unused entry recorded for this request.

    Concurrent agents (parallel graph nodes or tool calls) finish in a different
    order on every run, so entries are matched by request body, not position. A
    sequential run always matches the next entry in recorded order.
    """
    request_body = _decode_request_body(request)
    with _QUEUE_LOCK:
        if not queue:
            raise ReplayExhaustedError(
                "trace replay queue is empty -- re-record your trace"
            )
        for index, entry in enumerate(queue):
            if entry.request == request_body:
                del queue[index]
                return entry
    raise ReplayMismatchError(
        "request body does not match any unused replay entry -- re-record your "
        "trace after changing anything the model sees"
    )


class ReplayTransport(httpx.BaseTransport):
    def __init__(self, entries: list[AnyEntry] | deque[AnyEntry]) -> None:
        self._queue = entries if isinstance(entries, deque) else deque(entries)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        entry = _take_entry(self._queue, request)
        if isinstance(entry, StreamEntry):
            return httpx.Response(
                status_code=200,
                headers={"content-type": "text/event-stream"},
                stream=_SingleChunkStream(entry.body.encode()),
                request=request,
            )
        status_code = 200 if isinstance(entry, ChatEntry) else entry.status_code
        return httpx.Response(
            status_code=status_code,
            headers={"content-type": "application/json"},
            content=json.dumps(entry.response).encode(),
            request=request,
        )


class AsyncReplayTransport(httpx.AsyncBaseTransport):
    def __init__(self, entries: list[AnyEntry] | deque[AnyEntry]) -> None:
        self._queue = entries if isinstance(entries, deque) else deque(entries)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        entry = _take_entry(self._queue, request)
        if isinstance(entry, StreamEntry):
            await asyncio.sleep(0)
            return httpx.Response(
                status_code=200,
                headers={"content-type": "text/event-stream"},
                stream=_AsyncSingleChunkStream(entry.body),
                request=request,
            )
        status_code = 200 if isinstance(entry, ChatEntry) else entry.status_code
        return httpx.Response(
            status_code=status_code,
            headers={"content-type": "application/json"},
            content=json.dumps(entry.response).encode(),
            request=request,
        )


# Re-export load_trace so _client.py only needs one import
__all__ = ["AsyncReplayTransport", "ReplayTransport", "load_trace"]
