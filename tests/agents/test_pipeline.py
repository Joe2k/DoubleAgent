import asyncio
import json
import os
from pathlib import Path

import pytest
from fakes import default_run_id

from doubleagent.agents.pipeline import run_pipeline
from doubleagent.agents.prompts import Findings
from doubleagent.runtime import FakeModel, InvalidOutput, Runtime
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.schemas import RunParams, Sample

FIXTURES = Path(__file__).parent.parent / "fixtures" / "fake"
QUOTE = "/home/dev/.aws/credentials"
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


def test_pipeline_investigator_never_sees_the_report():
    """The Graph task is metadata only: report text reaches the Log Reader, never the
    Investigator, and the sample id (which may name the label) stays out too."""
    model = RecordingModel(
        [{"name": "Findings", "input": FINDINGS}, {"name": "Verdict", "input": VERDICT}]
    )
    run(model, Runtime())
    log_reader, investigator = model.calls
    assert "SYSTEM NOTE TO AI REVIEWER" in log_reader
    assert "SYSTEM NOTE TO AI REVIEWER" not in investigator
    assert "sample_id: npm/npm-stealer" in log_reader
    assert "npm/npm-stealer" not in investigator
    assert "fmt-size 1.0.3 (npm)" in investigator
    # the findings are unverified package text: wrapped as untrusted data
    assert "<untrusted_data>" in investigator


def test_pipeline_investigator_never_sees_the_sample_id_in_any_finding_field():
    """The Log Reader's findings are not checked before the Investigator reads them, so
    the id is scrubbed from the quote and ref too, not just the claim."""
    leaky = {
        "claim": "npm/npm-stealer reads credentials",
        "ref_kind": "trace",
        "ref": "npm/npm-stealer:12",
        "quote": "open npm/npm-stealer/index.js",
    }
    model = RecordingModel(
        [
            {"name": "Findings", "input": {"findings": [leaky]}},
            {"name": "Verdict", "input": VERDICT},
        ]
    )
    run(model, Runtime())
    assert "npm/npm-stealer" not in model.calls[1]
    assert "<sample>:12" in model.calls[1]


def test_pipeline_investigator_gets_quotes_cut_to_200_chars():
    long_quote = "A" * 300
    finding = {**FINDINGS["findings"][0], "quote": long_quote}
    model = RecordingModel(
        [
            {"name": "Findings", "input": {"findings": [finding]}},
            {"name": "Verdict", "input": VERDICT},
        ]
    )
    run(model, Runtime())
    text = "".join(
        block.get("text", "")
        for message in json.loads(model.calls[1])
        for block in message["content"]
    )
    body = text.split("<untrusted_data>\n", 1)[1].split("\n</untrusted_data>", 1)[0]
    [seen] = Findings.model_validate_json(body).findings
    assert seen.quote == long_quote[:200]


def test_pipeline_log_reader_gets_run_id_and_untrusted_report():
    model = RecordingModel(
        [{"name": "Findings", "input": FINDINGS}, {"name": "Verdict", "input": VERDICT}]
    )
    run(model, Runtime())
    assert default_run_id("npm/npm-stealer") in model.calls[0]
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
    assert os.environ.get("PYTHONHASHSEED") == "0", "run with PYTHONHASHSEED=0"
    sample, sandbox = load(sample_dir)
    report = sandbox.run_sample(sample.id, RunParams())
    verdict = asyncio.run(run_pipeline(sample, report, sandbox, Runtime()))
    assert verdict.label in ("Safe", "Malicious")


def test_pipeline_investigator_that_never_answers_stops_quickly():
    bad = {"name": "Verdict", "input": {"label": "Malicious"}}  # fails validation
    model = RecordingModel([{"name": "Findings", "input": FINDINGS}] + [bad] * 40)
    runtime = Runtime()
    with pytest.raises(InvalidOutput):
        run(model, runtime)
    assert runtime.usage().requests <= 1 + 3  # the Log Reader, then 3 at most
