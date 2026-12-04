"""Scripted models shared by the agents tests."""

import json

from doubleagent.runtime import FakeModel


class RoleModel(FakeModel):
    """One scripted FakeModel per agent role, picked by system prompt, since analysts
    run in parallel. Keeps the messages of every call per role."""

    def __init__(self, replies: dict[str, list]) -> None:
        super().__init__([])
        self.models = {prompt: FakeModel(r) for prompt, r in replies.items()}
        self.calls: dict[str, list[str]] = {prompt: [] for prompt in replies}

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kwargs):
        prompt = system_prompt or ""
        self.calls[prompt].append(json.dumps(messages))
        async for event in self.models[prompt].stream():
            yield event


def findings(*items: dict) -> dict:
    return {"name": "Findings", "input": {"findings": list(items)}}
