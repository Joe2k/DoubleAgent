from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass
class ChatEntry:
    seq: int
    request: dict[str, Any]
    response: dict[str, Any]


@dataclass
class ErrorEntry:
    seq: int
    request: dict[str, Any]
    status_code: int
    response: dict[str, Any]


@dataclass
class StreamEntry:
    seq: int
    request: dict[str, Any]
    body: str


AnyEntry = ChatEntry | ErrorEntry | StreamEntry


def serialize_entry(entry: AnyEntry) -> str:
    data: dict[str, Any]
    if isinstance(entry, ChatEntry):
        data = {
            "kind": "chat",
            "seq": entry.seq,
            "request": entry.request,
            "response": entry.response,
        }
    elif isinstance(entry, ErrorEntry):
        data = {
            "kind": "error",
            "seq": entry.seq,
            "request": entry.request,
            "status_code": entry.status_code,
            "response": entry.response,
        }
    else:
        data = {
            "kind": "stream",
            "seq": entry.seq,
            "request": entry.request,
            "body": entry.body,
        }
    return json.dumps(data)


def deserialize_entry(line: str) -> AnyEntry:
    data: dict[str, Any] = json.loads(line)
    kind: str = data["kind"]
    seq: int = data["seq"]
    request: dict[str, Any] = data["request"]
    if kind == "chat":
        return ChatEntry(seq=seq, request=request, response=data["response"])
    if kind == "error":
        return ErrorEntry(
            seq=seq,
            request=request,
            status_code=data["status_code"],
            response=data["response"],
        )
    if kind == "stream":
        return StreamEntry(seq=seq, request=request, body=data["body"])
    raise ValueError(f"unknown trace entry kind: {kind!r}")


def load_trace(path: str) -> list[AnyEntry]:
    with open(path) as f:
        return [deserialize_entry(line) for line in f if line.strip()]
