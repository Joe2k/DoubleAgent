# LLM compatibility library

The course library records OpenAI-compatible HTTP requests and responses, then
replays the same requests without network access. Application code uses ordinary
OpenAI or Strands APIs; the evaluation runner selects recording and replay.

For the OpenAI SDK:

```python
from llm_compat import AsyncOpenAI, OpenAI
```

Replace `llm_compat` with `openai` to use the native clients. Explicit client
arguments, including `api_key`, `base_url`, `timeout`, and `max_retries`, are
accepted. Without explicit settings, the course clients default to OpenRouter
and `OPENROUTER_API_KEY`; the native OpenAI SDK has different defaults.

## Observing traffic without traces

`hooked_async_openai` returns an async OpenAI client class whose HTTP requests
and responses pass through your own async hooks, with no recording or replay:

```python
from llm_compat import hooked_async_openai

client_class = hooked_async_openai(
    on_request=[count_request],    # async (httpx.Request) -> None; may raise
    on_response=[record_usage],    # async (httpx.Response) -> None
    timeout=lambda: seconds_left(),  # optional, evaluated per client
)
```

Use it as `OpenRouterModel(client_class=client_class, ...)` to enforce request
budgets or tally usage and cost. Each instance gets a fresh HTTP client. The
OpenAI SDK reports an exception raised in a request hook as
`APIConnectionError`, with the original exception as its cause.

## OpenRouter with Strands

Install the `strands` extra and use:

```python
from llm_compat import AsyncOpenAI
from llm_compat.strands import OpenRouterModel

model = OpenRouterModel(
    client_class=AsyncOpenAI,
    model_id="your-model-id",
    client_args={"max_retries": 0},
    stateful=False,
)
```

`OpenRouterModel` follows Strands' `OpenAIResponsesModel` configuration and adds
`client_class`, an async OpenAI client constructor. It defaults to
`openai.AsyncOpenAI`, `https://openrouter.ai/api/v1`, and `OPENROUTER_API_KEY`.
Pass `llm_compat.AsyncOpenAI` for recording/replay. Changing the client import
above to `from openai import AsyncOpenAI` disables recording/replay while keeping
the provider. Model setup and application code need no trace logic.

Strands 1.55.1's Responses provider displays reasoning but discards the complete
reasoning output items when constructing later requests. `OpenRouterModel`
preserves the response's complete output in an opaque Strands content block and
restores it in subsequent requests, including reasoning text, encrypted content,
summaries, message and tool-call IDs, argument strings, and gateway extensions.
This works with either client constructor and with Strands session serialization.
Keep retained assistant messages intact; their original output is resent even
if their displayed text is edited. Streams that end without a terminal Responses
event raise an error instead of executing partial tool calls.

OpenRouter's Responses API is stateless, so keep `stateful=False`. Retaining the
actual output items is necessary; requesting `reasoning.encrypted_content` alone
does not fix lost history. The provider preserves encrypted content when returned
and also supports models that return plaintext reasoning. See the
[OpenAI reasoning guide](https://developers.openai.com/api/docs/guides/reasoning)
and [OpenRouter Responses documentation](https://openrouter.ai/docs/api_reference/responses/overview).

Request formatting and configuration reuse Strands' Responses provider; streaming
and history restoration live here. `structured_output()` also uses the injected
client. `count_tokens()` always uses Strands' local estimate, including when
`use_native_token_count=True`; it does not make an OpenAI token-counting request.
Changes to Strands' provider internals may require updating this implementation.

## Native Strands provider shims

`OpenAIModel` (Chat Completions) and `OpenAIResponsesModel` are also available from
`llm_compat.strands`. Replace that module with `strands.models` to use either
native provider. These shims preserve Strands' constructor configuration, request
formatting, and streaming behavior, including its reasoning limitations. They
do not use `OpenRouterModel` or its history preservation.
Importing the basic `llm_compat` package does not import or require Strands.

## Evaluation

Set exactly one of `LLM_RECORD_FILE` or `LLM_REPLAY_FILE` to a JSONL trace path.
With neither set, requests run live. Recording appends to the chosen file, so
use a fresh path for each independent submission trace. Replay does not require
an API key and disables HTTP retries. Each replayed request must exactly match
a recorded JSON request body.

Replay serves each request from the earliest unused entry with an identical
request body. A sequential run therefore consumes its trace in recorded order,
while concurrent agents (parallel Strands `Graph` nodes, or parallel tool calls
that invoke models) replay correctly even though they finish in a different
order on every run. Concurrent code must still send the same request bodies on
every run. Strands `Graph` lists a join node's inputs in hash order, so record
and replay such graphs with the same fixed `PYTHONHASHSEED`. Sort anything your
own code gathers from concurrent branches before putting it in a prompt, and do
not let two concurrent requests have identical bodies, since they could receive
each other's recorded responses.

An evaluator can wrap the entire run to require complete trace consumption:

```python
from llm_compat import trace_session

with trace_session() as trace:
    # Construct providers inside the context. Include all agent calls and
    # follow-up repairs before leaving it.
    result = await run_submission()

request_count = trace.request_count
```

The context reads the environment once, shares its state with clients and
providers constructed inside it, and rejects unused replay entries when the
run succeeds. If the run raises an exception, that original exception is
preserved. Nested evaluation contexts have independent trace state. Without an
explicit context, each client or shim model gets its own state from the
environment. The `OpenAIModel` and `OpenAIResponsesModel` shims share this state
across their requests. `OpenRouterModel` delegates tracing entirely to the
injected client and constructs a fresh client for each request: use the evaluator's
`trace_session()` around the complete run so those clients share one replay queue
and recording sequence across tool rounds. Keep that context in the evaluator,
outside application code.

Strands creates and closes an OpenAI HTTP client for each model request. The
shims provide fresh transports and close their network connections and recording
files after each request, while preserving trace order across tool rounds.

Injected `client=` and `http_client=` objects retain native behavior in live
mode. Recording and replay reject them explicitly because arbitrary injected
clients can bypass the course transport. Use the evaluator's `trace_session()`
boundary for strict complete-trace validation; an individual final answer may
still require a follow-up repair. Record new traces after changing request bodies,
including when adopting `OpenRouterModel`'s preserved reasoning history.

## Development

```sh
uv sync --extra strands
uv run pytest
uv run ruff check src tests
uv run ty check src tests
```
