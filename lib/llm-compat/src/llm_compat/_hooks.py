from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

import httpx
import openai

from ._client import _OPENROUTER_BASE_URL

RequestHook = Callable[[httpx.Request], Awaitable[None]]
ResponseHook = Callable[[httpx.Response], Awaitable[None]]


def hooked_async_openai(
    *,
    on_request: Sequence[RequestHook] = (),
    on_response: Sequence[ResponseHook] = (),
    timeout: Callable[[], float] | None = None,
) -> type[openai.AsyncOpenAI]:
    """Return an async OpenAI client class whose HTTP traffic passes through hooks.

    Each instance gets a fresh HTTP client, so the class can be used as a
    Strands `client_class`, which opens and closes a client per request.
    `on_request` hooks run before each request is sent and may raise to stop it
    (the OpenAI SDK reports this as `APIConnectionError`, with the hook's
    exception as its cause);
    `on_response` hooks run when response headers arrive. `timeout`, if given,
    is called at construction to set that client's timeout. There is no
    recording or replay; defaults match the course clients (OpenRouter and
    `OPENROUTER_API_KEY`).
    """

    class HookedAsyncOpenAI(openai.AsyncOpenAI):
        def __init__(self, **kwargs: Any) -> None:
            kwargs.setdefault("base_url", _OPENROUTER_BASE_URL)
            kwargs.setdefault("api_key", os.environ.get("OPENROUTER_API_KEY"))
            if timeout is not None:
                kwargs["timeout"] = timeout()
            kwargs["http_client"] = httpx.AsyncClient(
                transport=httpx.AsyncHTTPTransport(),
                timeout=kwargs.get("timeout", openai.DEFAULT_TIMEOUT),
                event_hooks={
                    "request": list(on_request),
                    "response": list(on_response),
                },
            )
            super().__init__(**kwargs)

    return HookedAsyncOpenAI
