from __future__ import annotations

import json
import threading
from collections.abc import Callable
from io import TextIOWrapper
from typing import Any

import httpx

from ._trace import AnyEntry, ChatEntry, ErrorEntry, StreamEntry, serialize_entry


def _is_stream_response(request_body: dict[str, Any], response: httpx.Response) -> bool:
    content_type = response.headers.get("content-type", "").lower()
    return response.status_code == 200 and (
        content_type.startswith("text/event-stream")
        or request_body.get("stream") is True
    )


class RecordingTransport(httpx.BaseTransport):
    def __init__(
        self,
        inner: httpx.BaseTransport,
        trace_file: TextIOWrapper,
        *,
        next_sequence: Callable[[], int] | None = None,
        close_file: bool = False,
        lock: threading.Lock | None = None,
    ) -> None:
        self._inner = inner
        self._trace_file = trace_file
        self._seq = 0
        self._lock = lock if lock is not None else threading.Lock()
        self._next_sequence = next_sequence
        self._close_file = close_file

    def close(self) -> None:
        try:
            self._inner.close()
        finally:
            if self._close_file:
                self._trace_file.close()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        req_body: dict[str, Any] = json.loads(request.content)

        inner_response = self._inner.handle_request(request)
        resp_content = inner_response.read()
        inner_response.close()

        with self._lock:
            seq = self._next_sequence() if self._next_sequence else self._seq
            self._seq += 1
            entry: AnyEntry
            if _is_stream_response(req_body, inner_response):
                entry = StreamEntry(
                    seq=seq,
                    request=req_body,
                    body=resp_content.decode(),
                )
            elif inner_response.status_code == 200:
                resp_body: dict[str, Any] = json.loads(resp_content)
                entry = ChatEntry(seq=seq, request=req_body, response=resp_body)
            else:
                resp_body = json.loads(resp_content)
                entry = ErrorEntry(
                    seq=seq,
                    request=req_body,
                    status_code=inner_response.status_code,
                    response=resp_body,
                )
            self._trace_file.write(serialize_entry(entry) + "\n")
            self._trace_file.flush()

        # Strip content-encoding: the response body is already decoded at this
        # point (inner_response.read() decompresses), so passing the original
        # encoding header would cause httpx to double-decompress.
        fwd_headers = {
            k: v
            for k, v in inner_response.headers.items()
            if k.lower() != "content-encoding"
        }
        return httpx.Response(
            status_code=inner_response.status_code,
            headers=fwd_headers,
            content=resp_content,
            request=request,
        )


class AsyncRecordingTransport(httpx.AsyncBaseTransport):
    def __init__(
        self,
        inner: httpx.AsyncBaseTransport,
        trace_file: TextIOWrapper,
        *,
        next_sequence: Callable[[], int] | None = None,
        close_file: bool = False,
        lock: threading.Lock | None = None,
    ) -> None:
        self._inner = inner
        self._trace_file = trace_file
        self._seq = 0
        self._lock = lock if lock is not None else threading.Lock()
        self._next_sequence = next_sequence
        self._close_file = close_file

    async def aclose(self) -> None:
        try:
            await self._inner.aclose()
        finally:
            if self._close_file:
                self._trace_file.close()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req_body: dict[str, Any] = json.loads(request.content)

        inner_response = await self._inner.handle_async_request(request)
        resp_content = await inner_response.aread()
        await inner_response.aclose()

        with self._lock:
            seq = self._next_sequence() if self._next_sequence else self._seq
            self._seq += 1
            entry: AnyEntry
            if _is_stream_response(req_body, inner_response):
                entry = StreamEntry(
                    seq=seq,
                    request=req_body,
                    body=resp_content.decode(),
                )
            elif inner_response.status_code == 200:
                resp_body: dict[str, Any] = json.loads(resp_content)
                entry = ChatEntry(seq=seq, request=req_body, response=resp_body)
            else:
                resp_body = json.loads(resp_content)
                entry = ErrorEntry(
                    seq=seq,
                    request=req_body,
                    status_code=inner_response.status_code,
                    response=resp_body,
                )
            self._trace_file.write(serialize_entry(entry) + "\n")
            self._trace_file.flush()

        # Strip content-encoding: the response body is already decoded at this
        # point (aread() decompresses), so passing the original encoding header
        # would cause httpx to double-decompress.
        fwd_headers = {
            k: v
            for k, v in inner_response.headers.items()
            if k.lower() != "content-encoding"
        }
        return httpx.Response(
            status_code=inner_response.status_code,
            headers=fwd_headers,
            content=resp_content,
            request=request,
        )
