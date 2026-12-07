import pytest
from pydantic import ValidationError

from doubleagent.schemas import (
    InvestigatorDecision,
    Manifest,
    McpToolCall,
    RunParams,
    Sample,
    Verdict,
)


def test_runparams_key_is_stable_and_order_independent():
    a = RunParams(env_set={"B": "1", "A": "2"})
    b = RunParams(env_set={"A": "2", "B": "1"})
    assert a.key() == b.key() and len(a.key()) == 16


def test_runparams_rejects_bad_env_and_large_offsets():
    with pytest.raises(ValidationError):
        RunParams(env_set={"bad key": "x"})
    with pytest.raises(ValidationError):
        RunParams(env_set={"A": "x" * 201})
    with pytest.raises(ValidationError):
        RunParams(clock_offset_days=731)
    with pytest.raises(ValidationError):
        RunParams(mcp_call=McpToolCall(name="t", args={"x": "y" * 5000}))


def test_investigator_decision_requires_exactly_one():
    v = Verdict(label="Safe", confidence=0.9, findings=[], explanation="ok")
    InvestigatorDecision(verdict=v, reason="r")
    InvestigatorDecision(followup_run=RunParams(clock_offset_days=30), reason="r")
    with pytest.raises(ValidationError):
        InvestigatorDecision(reason="r")
    with pytest.raises(ValidationError):
        InvestigatorDecision(verdict=v, followup_run=RunParams(), reason="r")


def test_manifest_digest_ignores_key_order_and_detects_changes():
    s = Sample(
        id="npm/x",
        ecosystem="npm",
        name="x",
        version="1.0.0",
        label="Malicious",
        dataset="datadog",
        artifact="npm/x.zip",
        sha256="0" * 64,
        language="js",
    )
    m1 = Manifest(split="test", seed=1, samples=[s])
    m2 = Manifest.model_validate_json(m1.model_dump_json())
    assert m1.digest() == m2.digest()
    assert m1.digest() != Manifest(split="test", seed=2, samples=[s]).digest()


def test_runparams_key_distinguishes_and_normalizes():
    assert RunParams().key() != RunParams(clock_offset_days=1).key()
    a = RunParams(mcp_call=McpToolCall(name="t", args={"a": 1, "b": 2}))
    b = RunParams(mcp_call=McpToolCall(name="t", args={"b": 2, "a": 1}))
    assert a.key() == b.key()
    assert (
        RunParams(env_unset=("B", "A")).key() == RunParams(env_unset=("A", "B")).key()
    )
    with pytest.raises(ValidationError):
        RunParams(env_unset=("bad key",))


def test_mcp_tool_call_rejects_non_json_args():
    with pytest.raises(ValidationError):
        McpToolCall(name="t", args={"x": {1, 2}})


def test_extra_fields_forbidden():
    with pytest.raises(ValidationError):
        RunParams.model_validate_json('{"clock_offset": 30}')
    with pytest.raises(ValidationError):
        McpToolCall.model_validate({"name": "t", "args": {}, "x": 1})


def test_phases_canonical_and_nonempty():
    k = RunParams(phases=("execute", "install")).key()
    assert k == RunParams(phases=("install", "execute", "install")).key()
    with pytest.raises(ValidationError):
        RunParams(phases=())


def test_env_set_unset_overlap_and_control_chars():
    with pytest.raises(ValidationError):
        RunParams(env_set={"A": "1"}, env_unset=("A",))
    for bad in ("a\x00b", "a\nb", "a\x7fb"):
        with pytest.raises(ValidationError):
            RunParams(env_set={"A": bad})


def test_nan_args_rejected():
    for bad in (float("nan"), float("inf")):
        with pytest.raises(ValidationError):
            McpToolCall(name="t", args={"x": bad})


def test_key_ignores_explicit_defaults():
    assert RunParams().key() == RunParams(clock_offset_days=0, env_set={}).key()


def test_full_dependencies_are_the_default_and_keep_run_ids():
    assert RunParams().dependencies == "full"
    assert RunParams().key() == RunParams(dependencies="full").key()
    assert RunParams().key() != RunParams(dependencies="exact").key()
    with pytest.raises(ValidationError):
        RunParams(dependencies="live")  # ty: ignore[invalid-argument-type]
