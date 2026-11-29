"""Trace state shared by provider calls, with an explicit evaluation boundary."""

from __future__ import annotations

import os
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock
from typing import Any

import httpx

from ._errors import CompatConfigError, ReplayMismatchError
from ._recorder import AsyncRecordingTransport, RecordingTransport
from ._replayer import AsyncReplayTransport, ReplayTransport
from ._trace import AnyEntry, load_trace


class TraceSession:
    """Record or replay one run, possibly using several provider instances."""

    def __init__(
        self, replay_entries: list[AnyEntry] | deque[AnyEntry] | None = None
    ) -> None:
        self._record_file = os.environ.get("LLM_RECORD_FILE")
        replay_file = os.environ.get("LLM_REPLAY_FILE")
        if self._record_file and replay_file:
            raise CompatConfigError("set LLM_RECORD_FILE or LLM_REPLAY_FILE, not both")
        if replay_entries is None and replay_file:
            replay_entries = load_trace(replay_file)
        self._replay: deque[AnyEntry] | None
        if replay_entries is None:
            self._replay = None
        elif isinstance(replay_entries, deque):
            self._replay = replay_entries
        else:
            self._replay = deque(replay_entries)
        self._replay_size = len(self._replay) if self._replay is not None else 0
        self._recorded_count = 0
        self._recording_lock = Lock()

    @property
    def active(self) -> bool:
        return bool(self._record_file) or self._replay is not None

    @property
    def request_count(self) -> int:
        """Number of recorded responses or consumed replay entries."""
        if self._replay is not None:
            return self._replay_size - len(self._replay)
        return self._recorded_count

    def _next_sequence(self) -> int:
        # Called while a recorder holds the session's shared recording lock.
        sequence = self._recorded_count
        self._recorded_count += 1
        return sequence

    def _client_args(self, supplied: dict[str, Any]) -> dict[str, Any]:
        args = dict(supplied)
        if self.active and args.get("http_client") is not None:
            raise CompatConfigError(
                "record/replay does not support an injected http_client"
            )
        if self._replay is not None:
            args.update(api_key="replay-mode", max_retries=0)
        return args

    def sync_client_args(self, supplied: dict[str, Any]) -> dict[str, Any]:
        args = self._client_args(supplied)
        if self._replay is not None:
            args["http_client"] = httpx.Client(transport=ReplayTransport(self._replay))
        elif self._record_file:
            trace_file = open(self._record_file, "a")  # noqa: SIM115 -- transport owns it
            args["http_client"] = httpx.Client(
                transport=RecordingTransport(
                    httpx.HTTPTransport(),
                    trace_file,
                    next_sequence=self._next_sequence,
                    close_file=True,
                    lock=self._recording_lock,
                )
            )
        return args

    def async_client_args(self, supplied: dict[str, Any]) -> dict[str, Any]:
        args = self._client_args(supplied)
        if self._replay is not None:
            args["http_client"] = httpx.AsyncClient(
                transport=AsyncReplayTransport(self._replay)
            )
        elif self._record_file:
            trace_file = open(self._record_file, "a")  # noqa: SIM115 -- transport owns it
            args["http_client"] = httpx.AsyncClient(
                transport=AsyncRecordingTransport(
                    httpx.AsyncHTTPTransport(),
                    trace_file,
                    next_sequence=self._next_sequence,
                    close_file=True,
                    lock=self._recording_lock,
                )
            )
        return args

    def assert_consumed(self) -> None:
        if self._replay:
            raise ReplayMismatchError(f"Replay has {len(self._replay)} unused entries")


_session: ContextVar[TraceSession | None] = ContextVar("llm_compat_trace", default=None)


def current_session() -> TraceSession:
    """Use the evaluator's session, or start an independent provider session."""
    active = _session.get()
    return active if active is not None else TraceSession()


@contextmanager
def trace_session() -> Iterator[TraceSession]:
    """Wrap a complete evaluation and reject unused replay entries on success.

    Clients and Strands providers constructed inside this context share its trace.
    Put this boundary in the evaluator, around all agent calls and any repairs.
    Exceptions from the evaluation are preserved instead of being masked by an
    additional unused-entry error.
    """
    session = TraceSession()
    token = _session.set(session)
    try:
        yield session
        session.assert_consumed()
    finally:
        _session.reset(token)
