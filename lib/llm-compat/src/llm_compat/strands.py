"""Strands providers for OpenRouter and course record/replay.

OpenRouterModel preserves Responses history and accepts an OpenAI constructor.
For the OpenAIModel/OpenAIResponsesModel shims, replace ``llm_compat.strands``
with ``strands.models`` to use the stock providers without record/replay.
"""

from __future__ import annotations

from typing import Any, Unpack

from strands.models._openai_bedrock import BedrockMantleConfig
from strands.models.openai import Client
from strands.models.openai import OpenAIModel as _OpenAIModel
from strands.models.openai_responses import (
    OpenAIResponsesModel as _OpenAIResponsesModel,
)

from ._errors import CompatConfigError
from ._openrouter import OpenRouterModel
from ._session import current_session

__all__ = ["OpenAIModel", "OpenAIResponsesModel", "OpenRouterModel"]


class OpenAIModel(_OpenAIModel):
    """Chat Completions provider; accepts the stock Strands constructor arguments."""

    def __init__(
        self,
        client: Client | None = None,
        client_args: dict[str, Any] | None = None,
        bedrock_mantle_config: BedrockMantleConfig | None = None,
        **model_config: Unpack[_OpenAIModel.OpenAIConfig],
    ) -> None:
        self._trace_session = current_session()
        if self._trace_session.active and client is not None:
            raise CompatConfigError("record/replay does not support an injected client")
        super().__init__(
            client=client,
            client_args=client_args,
            bedrock_mantle_config=bedrock_mantle_config,
            **model_config,
        )

    def _resolve_client_args(self) -> dict[str, Any]:
        return self._trace_session.async_client_args(super()._resolve_client_args())


class OpenAIResponsesModel(_OpenAIResponsesModel):
    """Responses provider; accepts the stock Strands constructor arguments."""

    def __init__(
        self,
        client_args: dict[str, Any] | None = None,
        bedrock_mantle_config: BedrockMantleConfig | None = None,
        **model_config: Unpack[_OpenAIResponsesModel.OpenAIResponsesConfig],
    ) -> None:
        self._trace_session = current_session()
        super().__init__(
            client_args=client_args,
            bedrock_mantle_config=bedrock_mantle_config,
            **model_config,
        )

    def _resolve_client_args(self) -> dict[str, Any]:
        return self._trace_session.async_client_args(super()._resolve_client_args())
