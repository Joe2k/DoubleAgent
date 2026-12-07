"""Scripted models and fake-fixture helpers shared by the agents tests."""

import json
from pathlib import Path

from doubleagent.runtime import FakeModel
from doubleagent.sandbox.base import Sandbox
from doubleagent.schemas import RunParams, Sample

FAKE_FIXTURES = Path(__file__).parent.parent / "fixtures" / "fake"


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


def default_run_id(sample_dir: str) -> str:
    """The run id of a fake sample's default run, read from its sample.json."""
    sample_json = (FAKE_FIXTURES / sample_dir / "sample.json").read_text()
    return f"{Sample.model_validate_json(sample_json).sha256[:12]}-{RunParams().key()}"


def upload_line(sandbox: Sandbox, run_id: str) -> tuple[str, str]:
    """`(<run_id>:<line>, text)` of the one trace line that POSTs to /upload."""
    [hit] = sandbox.search_trace(run_id, r"POST /upload")
    ref, text = hit.split(": ", 1)
    return ref, text
