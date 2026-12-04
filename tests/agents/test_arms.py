"""Contract shared by every agent arm: the same Runtime limits end it the same way."""

import asyncio
from pathlib import Path

import pytest

from doubleagent.agents.pipeline import run_pipeline
from doubleagent.agents.single import run_single_agent
from doubleagent.agents.specialists import run_specialists, run_with_followups
from doubleagent.runtime import BudgetExhausted, FakeModel, InvalidOutput, Runtime
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.schemas import RunParams, Sample

FIXTURES = Path(__file__).parent.parent / "fixtures" / "fake"
ARMS = [run_pipeline, run_specialists, run_with_followups, run_single_agent]


def run(arm, runtime: Runtime):
    sandbox = FakeSandbox(FIXTURES)
    sample = Sample.model_validate_json(
        (FIXTURES / "npm" / "npm-stealer" / "sample.json").read_text()
    )
    report = sandbox.run_sample(sample.id, RunParams())
    model = FakeModel(["no structured output"] * 20)
    return asyncio.run(arm(sample, report, sandbox, runtime, model=model))


@pytest.mark.parametrize("arm", ARMS)
def test_request_limit_raises_budget_exhausted(arm):
    with pytest.raises(BudgetExhausted):
        run(arm, Runtime(request_limit=1))


@pytest.mark.parametrize("arm", ARMS)
def test_no_structured_output_raises_invalid_output(arm):
    with pytest.raises(InvalidOutput):
        run(arm, Runtime())
