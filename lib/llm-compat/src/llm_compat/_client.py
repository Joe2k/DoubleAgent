from __future__ import annotations

import os
from typing import Any

import openai

from ._session import TraceSession, current_session

_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"


def _client_args(kwargs: dict[str, Any]) -> tuple[TraceSession, dict[str, Any]]:
    entries = kwargs.pop("_replay_entries", None)
    session = TraceSession(entries) if entries is not None else current_session()
    # Preserve the course defaults while accepting the native client's keywords.
    kwargs.setdefault("base_url", _OPENROUTER_BASE_URL)
    kwargs.setdefault("api_key", os.environ.get("OPENROUTER_API_KEY"))
    return session, kwargs


class OpenAI(openai.OpenAI):
    def __init__(self, **kwargs: Any) -> None:
        session, args = _client_args(kwargs)
        super().__init__(**session.sync_client_args(args))


class AsyncOpenAI(openai.AsyncOpenAI):
    def __init__(self, **kwargs: Any) -> None:
        session, args = _client_args(kwargs)
        super().__init__(**session.async_client_args(args))
