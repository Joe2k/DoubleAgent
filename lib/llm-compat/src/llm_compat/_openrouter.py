"""OpenRouter Responses provider with complete reasoning history."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncGenerator
from types import SimpleNamespace
from typing import Any, Unpack

import openai
from pydantic import BaseModel
from strands.models._openai_errors import classify_openai_error
from strands.models.openai_responses import (
    OpenAIResponsesModel,
    _OpenAIResponsesStreamError,
)
from strands.types.content import Messages, SystemContentBlock
from strands.types.exceptions import (
    ContextWindowOverflowException,
    ModelThrottledException,
)
from strands.types.streaming import StreamEvent
from strands.types.tools import ToolChoice, ToolSpec

_OUTPUT_PREFIX = b"openrouter:responses-output:v1\n"


def _raise_model_error(error: openai.APIError | _OpenAIResponsesStreamError) -> None:
    match classify_openai_error(error):
        case "throttling":
            raise ModelThrottledException(str(error)) from error
        case "context_overflow":
            raise ContextWindowOverflowException(str(error)) from error
    raise error


def _usage(response: Any) -> Any:
    """Return usage with attribute access, whether or not openai parsed it.

    When the SDK cannot validate a provider response, `event.response` stays a
    plain dict. Strands reads usage with getattr, so wrap dicts accordingly.
    """
    usage = response.get("usage") if isinstance(response, dict) else response.usage
    if isinstance(usage, dict):
        return SimpleNamespace(
            **{
                key: SimpleNamespace(**value) if isinstance(value, dict) else value
                for key, value in usage.items()
            }
        )
    return usage


class OpenRouterModel(OpenAIResponsesModel):
    """Responses API provider with an injectable async OpenAI client constructor.

    The constructor and model configuration follow Strands' Responses provider.
    Supply llm_compat.AsyncOpenAI for recording/replay or openai.AsyncOpenAI for
    ordinary access. This provider contains no trace configuration or transport
    logic. It retains complete output items in Strands' opaque content blocks.
    """

    def __init__(
        self,
        client_class: type[openai.AsyncOpenAI] = openai.AsyncOpenAI,
        client_args: dict[str, Any] | None = None,
        **model_config: Unpack[OpenAIResponsesModel.OpenAIResponsesConfig],
    ) -> None:
        super().__init__(
            client_args={
                "base_url": "https://openrouter.ai/api/v1",
                "api_key": os.environ.get("OPENROUTER_API_KEY"),
                **(client_args or {}),
            },
            **model_config,
        )
        self._client_class = client_class

    async def stream(
        self,
        messages: Messages,
        tool_specs: list[ToolSpec] | None = None,
        system_prompt: str | None = None,
        *,
        tool_choice: ToolChoice | None = None,
        model_state: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> AsyncGenerator[StreamEvent]:
        request = self._format_request(
            messages, tool_specs, system_prompt, tool_choice, model_state
        )
        completed_items: dict[int, dict[str, Any]] = {}
        output: list[dict[str, Any]] = []
        data_type: str | None = None
        stop_reason = "stop"
        usage: Any = None

        async with self._client_class(**self._resolve_client_args()) as client:
            try:
                async with await client.responses.create(**request) as events:
                    yield self._format_chunk({"chunk_type": "message_start"})
                    async for event in events:
                        # Keep gateway extensions and field presence intact.
                        raw = event.model_dump(mode="json", exclude_unset=True)
                        kind = raw["type"]
                        if kind == "response.created":
                            if model_state is not None:
                                model_state["response_id"] = raw["response"]["id"]
                        elif kind in (
                            "response.output_text.delta",
                            "response.reasoning_text.delta",
                            "response.reasoning_summary_text.delta",
                        ):
                            next_type = (
                                "text"
                                if kind == "response.output_text.delta"
                                else "reasoning_content"
                            )
                            chunks, data_type = self._stream_switch_content(
                                next_type, data_type
                            )
                            for chunk in chunks:
                                yield chunk
                            yield self._format_chunk(
                                {
                                    "chunk_type": "content_delta",
                                    "data_type": data_type,
                                    "data": raw["delta"],
                                }
                            )
                        elif kind == "response.output_text.annotation.added":
                            annotation = raw["annotation"]
                            if annotation.get("type") == "url_citation":
                                yield self._format_chunk(
                                    {
                                        "chunk_type": "content_delta",
                                        "data_type": "citation",
                                        "data": annotation,
                                    }
                                )
                        elif kind == "response.output_item.done":
                            completed_items[raw["output_index"]] = raw["item"]
                        elif kind in ("response.failed", "error"):
                            error = (
                                raw["response"].get("error") or {}
                                if kind == "response.failed"
                                else raw
                            )
                            raise _OpenAIResponsesStreamError(
                                error.get("message"), error.get("code")
                            )
                        elif kind in ("response.completed", "response.incomplete"):
                            usage = _usage(event.response)
                            if kind == "response.completed":
                                output = raw["response"].get(
                                    "output",
                                    [
                                        completed_items[i]
                                        for i in sorted(completed_items)
                                    ],
                                )
                            else:
                                stop_reason = "length"
                            break
                    else:
                        raise RuntimeError(
                            "OpenRouter response stream ended before completion"
                        )
            except (openai.APIError, _OpenAIResponsesStreamError) as error:
                _raise_model_error(error)

        if data_type:
            yield self._format_chunk(
                {"chunk_type": "content_stop", "data_type": data_type}
            )
        calls = [item for item in output if item["type"] == "function_call"]
        for call in calls:
            tool = SimpleNamespace(
                id=call["call_id"],
                function=SimpleNamespace(
                    name=call["name"], arguments=call["arguments"]
                ),
            )
            for kind in ("content_start", "content_delta", "content_stop"):
                yield self._format_chunk(
                    {"chunk_type": kind, "data_type": "tool", "data": tool}
                )

        if output and not self.stateful:
            # A separate opaque block travels with this assistant message through
            # history copies, trimming and Strands session serialization. It does
            # not replace the normal displayed text/reasoning or tool blocks.
            payload = _OUTPUT_PREFIX + json.dumps(output).encode()
            yield {"contentBlockStart": {"start": {}}}
            yield {
                "contentBlockDelta": {
                    "delta": {"reasoningContent": {"redactedContent": payload}}
                }
            }
            yield {"contentBlockStop": {}}
        finish = "tool_calls" if calls else stop_reason
        yield self._format_chunk({"chunk_type": "message_stop", "data": finish})
        if usage:
            yield self._format_chunk({"chunk_type": "metadata", "data": usage})

    @classmethod
    def _format_request_messages(cls, messages: Messages) -> list[dict[str, Any]]:
        formatted: list[dict[str, Any]] = []
        for message in messages:
            for content in message["content"]:
                original = content.get("reasoningContent", {}).get(
                    "redactedContent", b""
                )
                if message["role"] == "assistant" and original.startswith(
                    _OUTPUT_PREFIX
                ):
                    formatted.extend(json.loads(original[len(_OUTPUT_PREFIX) :]))
                    break
            else:
                formatted.extend(super()._format_request_messages([message]))
        return formatted

    async def structured_output[T: BaseModel](
        self,
        output_model: type[T],
        prompt: Messages,
        system_prompt: str | None = None,
        **kwargs: Any,
    ) -> AsyncGenerator[dict[str, T | Any]]:
        request = self._format_request(prompt, system_prompt=system_prompt)
        request.pop("stream", None)
        async with self._client_class(**self._resolve_client_args()) as client:
            try:
                response = await client.responses.parse(
                    **request, text_format=output_model
                )
            except openai.APIError as error:
                _raise_model_error(error)
        if response.output_parsed is None:
            raise ValueError("No valid parsed output found in the OpenRouter response")
        yield {"output": response.output_parsed}

    async def count_tokens(
        self,
        messages: Messages,
        tool_specs: list[ToolSpec] | None = None,
        system_prompt: str | None = None,
        system_prompt_content: list[SystemContentBlock] | None = None,
    ) -> int:
        # Use Strands' local estimate without a separate OpenAI counting request.
        from strands.models import Model

        return await Model.count_tokens(
            self, messages, tool_specs, system_prompt, system_prompt_content
        )
