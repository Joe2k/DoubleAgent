import asyncio
import dataclasses
import os
from pathlib import Path

import pytest
from llm_compat._session import current_session

from doubleagent import cli
from doubleagent.eval import dataset, harness
from doubleagent.eval.dataset import NotFrozen
from doubleagent.runtime import BudgetExhausted, FakeModel, Runtime, Usage
from doubleagent.sandbox.base import BadRequest
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.schemas import (
    Attempt,
    BehaviorReport,
    Finding,
    Manifest,
    RunParams,
    Sample,
    Verdict,
)

FIXTURES = Path(__file__).parent.parent / "fixtures" / "fake"
SAMPLES = [
    Sample.model_validate_json((FIXTURES / d / "sample.json").read_text())
    for d in ("npm/npm-stealer", "npm/npm-benign", "mcp/mcp-bcc")
]
STEALER, BENIGN, BCC = (s.id for s in SAMPLES)
FINDING = Finding(claim="c", ref_kind="report", ref="network[0]", quote="q")


class CountingSandbox(FakeSandbox):
    """FakeSandbox that counts first runs (default params) and can fail some."""

    def __init__(self, fail: tuple[str, ...] = ()) -> None:
        super().__init__(FIXTURES)
        self.first_runs: list[str] = []
        self.fail = fail

    def run_sample(self, sample_id: str, params: RunParams) -> BehaviorReport:
        if params == RunParams():
            self.first_runs.append(sample_id)
        if sample_id in self.fail:
            raise BadRequest(f"no recorded run for {sample_id}")
        return super().run_sample(sample_id, params)


def verdict(label: str = "Malicious", findings: tuple[Finding, ...] = ()) -> Verdict:
    return Verdict.model_validate(
        {
            "label": label,
            "confidence": 0.9,
            "findings": list(findings),
            "explanation": "e",
        }
    )


class Answers:
    """An arm that always returns the same verdict, and records its calls."""

    def __init__(self, label: str = "Malicious", findings: tuple[Finding, ...] = ()):
        self.label, self.findings = label, findings
        self.calls: list[str] = []

    async def __call__(self, sample, report, sandbox, runtime) -> Verdict:
        self.calls.append(sample.id)
        return verdict(self.label, self.findings)


def no_rules(report: BehaviorReport) -> list[str]:
    return []


def all_valid(findings, sandbox, reports):
    return findings, 0


def write_manifest(tmp_path: Path, split: str = "dev", seed: int = 0) -> Path:
    manifest_dir = tmp_path / "manifests"
    manifest_dir.mkdir(exist_ok=True)
    manifest = Manifest.model_validate(
        {"split": split, "seed": seed, "samples": SAMPLES}
    )
    (manifest_dir / f"{split}.json").write_text(manifest.model_dump_json())
    return manifest_dir


def run(
    tmp_path: Path,
    arms: list[str],
    functions: dict | None = None,
    *,
    split: str = "dev",
    repeats: int = 1,
    concurrency: int = 4,
    budget_usd: float = 5.0,
    sandbox: FakeSandbox | None = None,
    fired_rules=no_rules,
    validate_findings=all_valid,
    guarddog=lambda sample: "Safe",
    manifest_dir: Path | None = None,
    make_runtime=Runtime,
) -> list[Attempt]:
    return asyncio.run(
        harness.run(
            split,
            arms,
            repeats,
            concurrency,
            budget_usd=budget_usd,
            sandbox=sandbox or FakeSandbox(FIXTURES),
            fired_rules=fired_rules,
            validate_findings=validate_findings,
            guarddog=guarddog,
            arm_functions=functions or {},
            manifest_dir=manifest_dir or write_manifest(tmp_path),
            runs_dir=tmp_path / "runs",
            make_runtime=make_runtime,
        )
    )


def by_sample(attempts: list[Attempt]) -> dict[str, Attempt]:
    return {a.sample_id: a for a in attempts}


def test_initial_run_shared_across_arms(tmp_path):
    sandbox = CountingSandbox()
    functions = {"pipeline": Answers(), "specialists": Answers()}
    attempts = run(
        tmp_path,
        ["rules_only", "guarddog", "pipeline", "specialists"],
        functions,
        sandbox=sandbox,
        repeats=2,
    )
    assert sorted(sandbox.first_runs) == sorted([STEALER, BENIGN, BCC])
    assert len(attempts) == 3 * 4 * 2
    assert [(a.repeat, a.sample_id, a.arm) for a in attempts[:4]] == [
        (0, STEALER, arm)
        for arm in ["rules_only", "guarddog", "pipeline", "specialists"]
    ]


def test_rules_override_recorded(tmp_path):
    def canary_on_stealer(report: BehaviorReport) -> list[str]:
        return ["canary_exfil"] if report.sample_id == STEALER else []

    attempts = run(
        tmp_path,
        ["pipeline"],
        {"pipeline": Answers("Safe")},
        fired_rules=canary_on_stealer,
    )
    stealer, benign = by_sample(attempts)[STEALER], by_sample(attempts)[BENIGN]
    assert stealer.label_raw == "Safe"
    assert stealer.label_final == "Malicious"
    assert stealer.rules_fired == ["canary_exfil"]
    assert stealer.outcome == "correct"
    assert (benign.label_final, benign.rules_fired, benign.outcome) == (
        "Safe",
        [],
        "correct",
    )


def test_invalid_output_is_invalid_not_safe(tmp_path):
    """Review Focus 3: garbage from the model is `invalid`, with no label at all."""

    async def garbage_model_arm(sample, report, sandbox, runtime: Runtime) -> Verdict:
        agent = runtime.agent(
            "judge", "judge", model_size="large", model=FakeModel(["garbage"] * 5)
        )
        result = await runtime.invoke(
            agent, "judge it", turns=5, structured_output_model=Verdict
        )
        raise AssertionError(f"expected InvalidOutput, got {result}")

    attempts = run(tmp_path, ["pipeline"], {"pipeline": garbage_model_arm})
    for a in attempts:
        assert a.outcome == "invalid"
        assert a.label_raw is None and a.label_final is None
        assert a.requests >= 1
    saved = harness.attempt_path(tmp_path / "runs", "dev", "pipeline", BENIGN, 0)
    assert Attempt.model_validate_json(saved.read_text()).outcome == "invalid"


def test_budget_exhausted_is_error_and_harness_continues(tmp_path):
    """Review Focus 3: one attempt running out of budget does not stop the others."""

    async def exhausts_on_stealer(sample, report, sandbox, runtime) -> Verdict:
        if sample.id == STEALER:
            raise BudgetExhausted("request limit 30 reached")
        return verdict("Safe" if sample.id == BENIGN else "Malicious")

    attempts = by_sample(
        run(tmp_path, ["followups"], {"followups": exhausts_on_stealer})
    )
    assert attempts[STEALER].outcome == "error"
    assert attempts[STEALER].label_final is None
    assert "BudgetExhausted: request limit 30 reached" in (
        attempts[STEALER].error or ""
    )
    assert attempts[BENIGN].outcome == attempts[BCC].outcome == "correct"


def test_timeout_is_timeout(tmp_path):
    async def slow(sample, report, sandbox, runtime) -> Verdict:
        raise TimeoutError("verdict deadline of 600 s passed")

    attempts = run(tmp_path, ["single_agent"], {"single_agent": slow})
    assert {a.outcome for a in attempts} == {"timeout"}
    assert {a.label_final for a in attempts} == {None}


def test_test_split_requires_freeze(tmp_path):
    sandbox = CountingSandbox()
    arm = Answers()
    manifest_dir = write_manifest(tmp_path, "test")

    def run_test_split() -> list[Attempt]:
        functions = {"pipeline": arm}
        return run(
            tmp_path,
            ["pipeline"],
            functions,
            split="test",
            sandbox=sandbox,
            manifest_dir=manifest_dir,
        )

    with pytest.raises(NotFrozen, match="not frozen"):
        run_test_split()

    dataset.freeze("test", manifest_dir)
    write_manifest(tmp_path, "test", seed=1)  # changed after the freeze
    with pytest.raises(NotFrozen, match="changed since it was frozen"):
        run_test_split()
    assert sandbox.first_runs == [] and arm.calls == []

    dataset.freeze("test", manifest_dir, force=True)  # re-freezing a new digest
    assert len(run_test_split()) == 3


class CostsOneDollar(Runtime):
    def usage(self) -> Usage:
        return dataclasses.replace(super().usage(), cost_usd=1.0)


def test_budget_guard_stops_before_overspend(tmp_path):
    arm = Answers()
    with pytest.raises(harness.BudgetGuardStop, match="budget guard") as stop:
        run(
            tmp_path,
            ["rules_only", "pipeline"],
            {"pipeline": arm},
            budget_usd=2.0,
            concurrency=1,
            make_runtime=CostsOneDollar,
        )
    # After one $1 attempt, 3 x $1 is over $2, so no other LLM attempt starts; the
    # free rules_only attempts still run.
    assert arm.calls == [STEALER]
    assert [(a.sample_id, a.arm) for a in stop.value.attempts] == [
        (STEALER, "rules_only"),
        (STEALER, "pipeline"),
        (BENIGN, "rules_only"),
        (BCC, "rules_only"),
    ]
    assert sum(a.cost_usd for a in stop.value.attempts) <= 2.0
    assert "$1.00 spent on 1 of 3 LLM attempts" in str(stop.value)


def test_budget_counts_only_attempts_this_run_makes(tmp_path):
    """A rerun that fills in one missing attempt is not projected as a full run."""
    run(tmp_path, ["pipeline"], {"pipeline": Answers()}, make_runtime=CostsOneDollar)
    harness.attempt_path(tmp_path / "runs", "dev", "pipeline", BCC, 0).unlink()
    arm = Answers()
    attempts = run(
        tmp_path,
        ["pipeline"],
        {"pipeline": arm},
        budget_usd=1.5,
        concurrency=1,
        make_runtime=CostsOneDollar,
    )
    assert arm.calls == [BCC]
    assert len(attempts) == len(SAMPLES)


def test_llm_attempt_records_to_its_own_trace_file(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_RECORD_FILE", "outer.jsonl")
    seen: dict[str, tuple[bool, str | None]] = {}

    async def arm(sample, report, sandbox, runtime) -> Verdict:
        await asyncio.sleep(0)  # let the concurrent attempts interleave
        seen[sample.id] = (current_session().active, os.environ.get("LLM_RECORD_FILE"))
        return verdict()

    attempts = run(tmp_path, ["pipeline"], {"pipeline": arm}, concurrency=3)
    assert seen == {s.id: (True, "outer.jsonl") for s in SAMPLES}
    assert os.environ["LLM_RECORD_FILE"] == "outer.jsonl"
    stealer = by_sample(attempts)[STEALER]
    path = harness.attempt_path(tmp_path / "runs", "dev", "pipeline", STEALER, 0)
    assert path.is_file()
    assert stealer.llm_log_file == str(path.with_suffix(".jsonl"))


def test_findings_checked_against_the_first_report(tmp_path):
    checked: list[list[str]] = []

    def first_valid(findings, sandbox, reports):
        checked.append([r.run_id for r in reports])
        return findings[:1], len(findings) - 1

    arm = Answers(findings=(FINDING, FINDING, FINDING))
    attempts = run(
        tmp_path, ["pipeline"], {"pipeline": arm}, validate_findings=first_valid
    )
    stealer = by_sample(attempts)[STEALER]
    assert (stealer.findings_total, stealer.findings_valid) == (3, 1)
    assert [f"{SAMPLES[0].sha256[:12]}-{RunParams().key()}"] in checked


def test_failed_first_run_is_an_error_for_every_arm(tmp_path):
    sandbox = CountingSandbox(fail=(BENIGN,))
    attempts = run(
        tmp_path, ["rules_only", "pipeline"], {"pipeline": Answers()}, sandbox=sandbox
    )
    failed = [a for a in attempts if a.sample_id == BENIGN]
    assert [a.outcome for a in failed] == ["error", "error"]
    assert all("first run failed" in (a.error or "") for a in failed)
    assert sandbox.first_runs.count(BENIGN) == 1


def test_baselines_use_their_own_labels(tmp_path):
    def canary_on_stealer(report: BehaviorReport) -> list[str]:
        return ["canary_exfil"] if report.sample_id == STEALER else []

    attempts = run(
        tmp_path,
        ["rules_only", "guarddog"],
        fired_rules=canary_on_stealer,
        guarddog=lambda sample: "Malicious",
    )
    rules = {a.sample_id: a for a in attempts if a.arm == "rules_only"}
    assert rules[STEALER].label_final == "Malicious"
    assert rules[STEALER].rules_fired == ["canary_exfil"]
    assert rules[BCC].label_final == "Safe" and rules[BCC].outcome == "incorrect"
    guard = {a.sample_id: a for a in attempts if a.arm == "guarddog"}
    assert guard[BENIGN].outcome == "incorrect" and guard[BENIGN].rules_fired == []


def test_bad_arms_rejected_before_any_run(tmp_path):
    sandbox = CountingSandbox()
    with pytest.raises(ValueError, match="unknown arms"):
        run(tmp_path, ["A"], sandbox=sandbox)
    with pytest.raises(ValueError, match="need a budget"):
        run(
            tmp_path,
            ["pipeline"],
            {"pipeline": Answers()},
            budget_usd=0,
            sandbox=sandbox,
        )
    assert sandbox.first_runs == []
    with pytest.raises(ValueError, match="not available yet"):
        harness.load_function("doubleagent.agents.nope:run_nope")


def test_cli_requires_hash_seed_for_llm_arms(monkeypatch, capsys):
    monkeypatch.delenv("PYTHONHASHSEED", raising=False)
    argv = ["eval", "run", "--split", "dev", "--arms", "pipeline", "--budget", "1"]
    with pytest.raises(SystemExit):
        cli.main([*argv, "--fixtures", str(FIXTURES)])
    assert "PYTHONHASHSEED=0" in capsys.readouterr().err


def test_only_canary_exfil_forces_malicious(tmp_path):
    def written_outside(report: BehaviorReport) -> list[str]:
        return ["canary_written_outside"] if report.sample_id == STEALER else []

    attempts = run(
        tmp_path,
        ["rules_only", "pipeline"],
        {"pipeline": Answers("Safe")},
        fired_rules=written_outside,
    )
    stealer = {a.arm: a for a in attempts if a.sample_id == STEALER}
    for attempt in stealer.values():
        assert attempt.rules_fired == ["canary_written_outside"]
        assert (attempt.label_final, attempt.outcome) == ("Safe", "incorrect")
    assert stealer["pipeline"].label_raw == "Safe"


def test_unexpected_exception_is_an_error_and_the_rest_go_on(tmp_path):
    def broken_for_stealer(findings, sandbox, reports):
        if reports[0].sample_id == STEALER:
            raise RuntimeError("evidence check bug")
        return findings, 0

    attempts = run(
        tmp_path,
        ["rules_only", "pipeline"],
        {"pipeline": Answers()},
        validate_findings=broken_for_stealer,
    )
    assert len(attempts) == 6
    failed = [a for a in attempts if a.outcome == "error"]
    assert [(a.sample_id, a.arm) for a in failed] == [(STEALER, "pipeline")]
    assert failed[0].error == "RuntimeError: evidence check bug"
    path = harness.attempt_path(tmp_path / "runs", "dev", "pipeline", STEALER, 0)
    assert Attempt.model_validate_json(path.read_text()) == failed[0]


def test_failure_after_the_model_keeps_its_cost(tmp_path):
    def broken(findings, sandbox, reports):
        raise RuntimeError("evidence check bug")

    attempts = run(
        tmp_path,
        ["pipeline"],
        {"pipeline": Answers()},
        validate_findings=broken,
        make_runtime=CostsOneDollar,
    )
    assert {(a.outcome, a.cost_usd, a.label_final) for a in attempts} == {
        ("error", 1.0, None)
    }
    assert all(a.verdict is not None for a in attempts)  # kept for inspection


def test_rerun_keeps_saved_attempts_and_retries_free_errors(tmp_path):
    manifest_dir = write_manifest(tmp_path)
    arms = ["rules_only", "pipeline"]
    first = run(
        tmp_path,
        arms,
        {"pipeline": Answers()},
        sandbox=CountingSandbox(fail=(BENIGN,)),
        manifest_dir=manifest_dir,
    )
    # An error that cost something is kept on rerun.
    pipeline = by_sample([a for a in first if a.arm == "pipeline"])
    paid = harness.attempt_path(tmp_path / "runs", "dev", "pipeline", BCC, 0)
    paid_error = pipeline[BCC].model_copy(
        update={
            "outcome": "error",
            "requests": 2,
            "cost_usd": 0.5,
            "error": "BudgetExhausted",
        }
    )
    paid.write_text(paid_error.model_dump_json())
    # A call that failed at OpenRouter counts as a request but cost nothing: retried.
    unbilled = harness.attempt_path(tmp_path / "runs", "dev", "pipeline", STEALER, 0)
    unbilled.write_text(
        pipeline[STEALER]
        .model_copy(update={"outcome": "error", "requests": 1, "error": "HTTP 429"})
        .model_dump_json()
    )

    sandbox, arm = CountingSandbox(), Answers()
    again = run(
        tmp_path, arms, {"pipeline": arm}, sandbox=sandbox, manifest_dir=manifest_dir
    )
    assert sorted(sandbox.first_runs) == sorted([BENIGN, STEALER])
    assert sorted(arm.calls) == sorted([BENIGN, STEALER])
    # rules_only says Safe (correct); the stub arm always says Malicious.
    assert [a.outcome for a in again if a.sample_id == BENIGN] == [
        "correct",
        "incorrect",
    ]
    assert by_sample([a for a in again if a.arm == "pipeline"])[BCC] == paid_error
    retried = by_sample([a for a in again if a.arm == "pipeline"])[STEALER]
    assert retried.error is None and retried.outcome == "correct"
    kept = [a for a in again if a.sample_id == STEALER and a.arm == "rules_only"]
    assert kept == [
        a for a in first if a.sample_id == STEALER and a.arm == "rules_only"
    ]
