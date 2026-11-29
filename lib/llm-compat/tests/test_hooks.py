"""Hooked clients see every request and response, without traces."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from llm_compat import hooked_async_openai


def test_hooks_see_each_request_and_response(monkeypatch: pytest.MonkeyPatch) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"object": "list", "data": []})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda: httpx.MockTransport(respond)
    )
    seen: list[str] = []
    timeouts: list[float] = []

    async def on_request(request: httpx.Request) -> None:
        seen.append(f"request {request.url.path}")

    async def on_response(response: httpx.Response) -> None:
        seen.append(f"response {response.status_code}")

    def timeout() -> float:
        timeouts.append(5.0)
        return 5.0

    client_class = hooked_async_openai(
        on_request=[on_request], on_response=[on_response], timeout=timeout
    )

    async def exercise() -> Any:
        for _ in range(2):
            async with client_class(api_key="key") as client:
                assert client.timeout == 5.0
                assert str(client.base_url) == "https://openrouter.ai/api/v1/"
                await client.models.list()

    asyncio.run(exercise())
    assert seen == ["request /api/v1/models", "response 200"] * 2
    assert timeouts == [5.0, 5.0]


def test_a_request_hook_can_stop_the_request(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"object": "list", "data": []})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda: httpx.MockTransport(respond)
    )

    async def refuse(request: httpx.Request) -> None:
        raise RuntimeError("request limit exhausted")

    client_class = hooked_async_openai(on_request=[refuse])

    async def exercise() -> None:
        async with client_class(api_key="key", max_retries=0) as client:
            await client.models.list()

    with pytest.raises(Exception) as raised:
        asyncio.run(exercise())
    # The OpenAI SDK wraps hook errors; the original stays in the cause chain.
    cause: BaseException | None = raised.value
    while cause is not None and not isinstance(cause, RuntimeError):
        cause = cause.__cause__ or cause.__context__
    assert str(cause) == "request limit exhausted"
    assert sent == []
