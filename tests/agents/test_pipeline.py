import asyncio
import json
import os
from pathlib import Path

import pytest

from doubleagent.agents.pipeline import run_pipeline
from doubleagent.runtime import FakeModel, InvalidOutput, Runtime
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.schemas import RunParams, Sample

FIXTURES = Path(__file__).parent.parent / "fixtures" / "fake"
QUOTE = "connect(3, {sa_family=AF_INET, sin_port=htons(443)"
FINDINGS = {
    "findings": [
        {
            "claim": "reads the fake AWS credentials",
            "ref_kind": "report",
            "ref": "sensitive_reads[0]",
            "quote": QUOTE,
        }
    ]
}
VERDICT = {
    "label": "Malicious",
    "confidence": 0.95,
    "findings": FINDINGS["findings"],
    "explanation": "reads credentials and sends them out",
}


class RecordingModel(FakeModel):
    """FakeModel that keeps the messages of every call."""

    def __init__(self, responses: list) -> None:
        super().__init__(responses)
        self.calls: list = []

    async def stream(self, messages, *args, **kwargs):
        self.calls.append(json.dumps(messages))
        async for event in super().stream(messages, *args, **kwargs):
            yield event


def load(sample_dir: str) -> tuple[Sample, FakeSandbox]:
    sandbox = FakeSandbox(FIXTURES)
    sample = Sample.model_validate_json(
        (FIXTURES / sample_dir / "sample.json").read_text()
    )
    return sample, sandbox


def run(model: FakeModel, runtime: Runtime):
    sample, sandbox = load("npm/npm-stealer")
    report = sandbox.run_sample(sample.id, RunParams())
    return asyncio.run(run_pipeline(sample, report, sandbox, runtime, model=model))


def test_pipeline_returns_verdict():
    runtime = Runtime()
    model = RecordingModel(
        [{"name": "Findings", "input": FINDINGS}, {"name": "Verdict", "input": VERDICT}]
    )
    verdict = run(model, runtime)
    assert verdict.label == "Malicious"
    assert runtime.usage().requests == 2
    # the Investigator's only call includes the Log Reader's finding
    assert "reads the fake AWS credentials" in model.calls[1]
    assert "reads the fake AWS credentials" not in model.calls[0]


def test_pipeline_log_reader_gets_run_id_and_untrusted_report():
    model = RecordingModel(
        [{"name": "Findings", "input": FINDINGS}, {"name": "Verdict", "input": VERDICT}]
    )
    run(model, Runtime())
    assert "3f0c575b87ad-44136fa355b3678a" in model.calls[0]
    assert "untrusted_data" in model.calls[0]


def test_pipeline_missing_verdict_raises_invalid_output():
    model = FakeModel([{"name": "Findings", "input": FINDINGS}, "no", "no", "no"])
    with pytest.raises(InvalidOutput):
        run(model, Runtime())


@pytest.mark.live
@pytest.mark.parametrize(
    "sample_dir", ["npm/npm-stealer", "npm/npm-benign", "mcp/mcp-bcc"]
)
def test_pipeline_live(sample_dir: str):
    assert os.environ.get("LLM_RECORD_FILE"), "set LLM_RECORD_FILE to record the run"
    sample, sandbox = load(sample_dir)
    report = sandbox.run_sample(sample.id, RunParams())
    verdict = asyncio.run(run_pipeline(sample, report, sandbox, Runtime()))
    assert verdict.label in ("Safe", "Malicious")
