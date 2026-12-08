"""Eval harness: every arm on the same frozen samples, one `Attempt` JSON per attempt.

- Each sample's first sandbox run (`RunParams()`) happens once and is shared by every
  arm and repeat, so arms differ only in how they judge the same report.
- LLM arms get a fresh `Runtime` and their own `llm_compat.trace_session()` recording to
  `runs/<split>/<arm>/<sample_id>.<repeat>.jsonl`.
- Hard rules override an LLM arm's label: `label_raw` is the arm's answer, `label_final`
  is Malicious when a forcing rule (`baselines.FORCING_RULES`) fired. A failed attempt
  has no label, never Safe. Every fired rule is still recorded in `rules_fired`.
- Arms, hard rules and the evidence check are passed in, so tests use stubs and the
  harness never waits on the sandbox or agents tracks.
- The budget guard projects (mean cost per LLM attempt) x (LLM attempts left) before
  each LLM attempt and stops starting new ones once that passes the budget. The free
  baselines keep running.
- An unexpected exception in one attempt becomes that attempt's `error`; the others go
  on. One after the arm returned (the evidence check) keeps the attempt's model usage.
  A rerun reuses every attempt whose JSON is already there, except errors that cost
  nothing (sandbox, GuardDog or harness failures, calls that failed at OpenRouter),
  which are retried.

Run with PYTHONHASHSEED=0 in the environment when Python starts (Graph join order).
"""

import asyncio
import importlib
import os
import time
from collections.abc import Awaitable, Callable, Generator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import llm_compat

from doubleagent.eval import baselines, dataset
from doubleagent.runtime import InvalidOutput, Runtime
from doubleagent.sandbox.base import Sandbox
from doubleagent.schemas import (
    Attempt,
    BehaviorReport,
    Finding,
    Label,
    Outcome,
    RunParams,
    Sample,
    Verdict,
)

type ArmFunction = Callable[
    [Sample, BehaviorReport, Sandbox, Runtime], Awaitable[Verdict]
]
type RulesFunction = Callable[[BehaviorReport], list[str]]
type ValidateFunction = Callable[
    [list[Finding], Sandbox, list[BehaviorReport]], tuple[list[Finding], int]
]
type GuarddogFunction = Callable[[Sample], Label]

LLM_ARMS = ("single_agent", "pipeline", "specialists", "followups")
ARMS = frozenset({"rules_only", "guarddog", *LLM_ARMS})
# Where the real functions live. Imported on first use, so the harness runs with stubs
# before the sandbox and agents PRs merge; tests always pass their own.
ARM_FUNCTIONS: dict[str, str] = {
    "single_agent": "doubleagent.agents.single:run_single_agent",
    "pipeline": "doubleagent.agents.pipeline:run_pipeline",
    "specialists": "doubleagent.agents.specialists:run_specialists",
    "followups": "doubleagent.agents.specialists:run_with_followups",
}
FIRED_RULES = "doubleagent.sandbox.rules:fired_rules"
VALIDATE_FINDINGS = "doubleagent.agents.evidence:validate_findings"
RUNS_DIR = Path("runs")


def load_function(target: str) -> Callable[..., Any]:
    """The function at `module:name`; ValueError naming it if it is not there yet."""
    module_name, name = target.split(":")
    try:
        return getattr(importlib.import_module(module_name), name)
    except (ImportError, AttributeError) as e:
        raise ValueError(f"{target} is not available yet ({e})") from e


class BudgetGuardStop(RuntimeError):
    """The projected spend passed the budget; `attempts` are the ones that finished."""

    def __init__(self, message: str, attempts: list[Attempt]) -> None:
        super().__init__(message)
        self.attempts = attempts


@dataclass
class _FirstRun:
    report: BehaviorReport | None
    rules_fired: list[str]
    error: str | None = None


@dataclass
class _Budget:
    limit_usd: float
    llm_attempts: int  # LLM attempts this run makes (saved ones are reused, free)
    spent_usd: float = 0.0
    finished: int = 0  # LLM attempts finished
    stop_message: str | None = None

    def check(self) -> bool:
        """True if another LLM attempt may start; sets `stop_message` once it may not."""
        if self.stop_message is None and self.finished:
            mean = self.spent_usd / self.finished
            projected = self.spent_usd + mean * (self.llm_attempts - self.finished)
            if projected > self.limit_usd:
                self.stop_message = (
                    f"budget guard: projected ${projected:.2f} is over the "
                    f"${self.limit_usd:.2f} budget (${self.spent_usd:.2f} spent on "
                    f"{self.finished} of {self.llm_attempts} LLM attempts)"
                )
        return self.stop_message is None


@dataclass
class _Plan:
    split: str
    runs_dir: Path
    sandbox: Sandbox
    fired_rules: RulesFunction
    validate_findings: ValidateFunction
    guarddog: GuarddogFunction
    arm_functions: dict[str, ArmFunction]
    make_runtime: Callable[[], Runtime]
    budget: _Budget
    first_runs: dict[str, asyncio.Future[_FirstRun]] = field(default_factory=dict)


async def run(
    split: str,
    arms: list[str],
    repeats: int = 1,
    concurrency: int = 4,
    *,
    budget_usd: float,
    sandbox: Sandbox,
    fired_rules: RulesFunction | None = None,
    validate_findings: ValidateFunction | None = None,
    guarddog: GuarddogFunction = baselines.guarddog,
    arm_functions: dict[str, ArmFunction] | None = None,
    manifest_dir: Path = dataset.MANIFEST_DIR,
    runs_dir: Path = RUNS_DIR,
    make_runtime: Callable[[], Runtime] = Runtime,
) -> list[Attempt]:
    """Run `arms` on every sample of `split`, `repeats` times each.

    Writes `runs/<split>/<arm>/<sample_id>.<repeat>.json` per attempt and returns the
    attempts in (repeat, sample, arm) order. Functions not passed in are imported from
    ARM_FUNCTIONS, FIRED_RULES and VALIDATE_FINDINGS. Raises ValueError before any
    sandbox or model call if an arm is unknown or its function is missing, NotFrozen if
    the test split is not frozen, and BudgetGuardStop, after in-flight attempts finish,
    if the budget guard trips.
    """
    unknown = sorted(set(arms) - ARMS)
    if unknown:
        raise ValueError(f"unknown arms {unknown}; choose from {sorted(ARMS)}")
    if repeats < 1 or concurrency < 1:
        raise ValueError("repeats and concurrency must be at least 1")
    llm_arms = [a for a in arms if a in LLM_ARMS]
    if llm_arms and budget_usd <= 0:
        raise ValueError("LLM arms need a budget above 0")
    given = arm_functions or {}
    functions = {a: given.get(a) or load_function(ARM_FUNCTIONS[a]) for a in llm_arms}
    fired_rules = fired_rules or load_function(FIRED_RULES)
    if llm_arms:
        validate_findings = validate_findings or load_function(VALIDATE_FINDINGS)
    else:  # never called without LLM arms
        validate_findings = validate_findings or (
            lambda findings, _s, _r: (findings, 0)
        )

    manifest = dataset.load(split, manifest_dir)
    if split == "test":
        dataset.assert_frozen(manifest, manifest_dir)

    jobs = [
        (repeat, sample, arm)
        for repeat in range(repeats)
        for sample in manifest.samples
        for arm in arms
    ]
    # The budget is for this invocation: saved attempts are reused for free.
    to_make = sum(
        arm in LLM_ARMS
        and _saved(attempt_path(runs_dir, split, arm, sample.id, repeat), sample)
        is None
        for repeat, sample, arm in jobs
    )
    plan = _Plan(
        split=split,
        runs_dir=runs_dir,
        sandbox=sandbox,
        fired_rules=fired_rules,
        validate_findings=validate_findings,
        guarddog=guarddog,
        arm_functions=functions,
        make_runtime=make_runtime,
        budget=_Budget(budget_usd, to_make),
    )
    slots = asyncio.Semaphore(concurrency)

    async def one(repeat: int, sample: Sample, arm: str) -> Attempt | None:
        async with slots:  # FIFO, so attempts start in job order
            path = attempt_path(runs_dir, split, arm, sample.id, repeat)
            attempt = _saved(path, sample)
            new = attempt is None
            if new:
                # Once tripped, no new LLM attempt starts; the baselines are free.
                if arm in LLM_ARMS and not plan.budget.check():
                    return None
                try:
                    attempt = await _attempt(plan, sample, arm, repeat)
                except Exception as e:  # noqa: BLE001 -- a harness bug; the rest go on
                    attempt = _blank(
                        sample, arm, repeat, "error", error=f"{type(e).__name__}: {e}"
                    )
                    _write(path, attempt)
            if arm in LLM_ARMS and new:
                plan.budget.finished += 1
                plan.budget.spent_usd += attempt.cost_usd
            return attempt

    async with asyncio.TaskGroup() as group:
        tasks = [group.create_task(one(*job)) for job in jobs]
    attempts = [a for t in tasks if (a := t.result()) is not None]
    if plan.budget.stop_message:
        raise BudgetGuardStop(
            f"{plan.budget.stop_message}; {len(attempts)} attempts saved under "
            f"{runs_dir / split}",
            attempts,
        )
    return attempts


def _saved(path: Path, sample: Sample) -> Attempt | None:
    """The attempt already saved at `path`, if a rerun should keep it.

    An error that cost nothing is retried (sandbox, GuardDog or harness failures, and
    model calls that failed at OpenRouter, which count as requests but are not
    billed); so is a file that does not parse or belongs to a sample that changed
    since. An error that cost something is kept, so a rerun never pays twice.
    """
    try:
        attempt = Attempt.model_validate_json(path.read_text())
    except OSError, ValueError:
        return None
    if attempt.sample_id != sample.id or attempt.label_true != sample.label:
        return None
    if attempt.outcome == "error" and attempt.cost_usd == 0:
        return None
    return attempt


def attempt_path(
    runs_dir: Path, split: str, arm: str, sample_id: str, repeat: int
) -> Path:
    """`runs/<split>/<arm>/<sample_id>.<repeat>.json` (sample ids hold one slash)."""
    return runs_dir / split / arm / f"{sample_id}.{repeat}.json"


async def _first_run(plan: _Plan, sample: Sample) -> _FirstRun:
    """The sample's shared first run and the rules it fired, made once per sample."""
    if sample.id not in plan.first_runs:
        plan.first_runs[sample.id] = asyncio.ensure_future(
            _make_first_run(plan, sample)
        )
    return await plan.first_runs[sample.id]


async def _make_first_run(plan: _Plan, sample: Sample) -> _FirstRun:
    try:
        report = await asyncio.to_thread(
            plan.sandbox.run_sample, sample.id, RunParams()
        )
        return _FirstRun(report, plan.fired_rules(report))
    except Exception as e:  # noqa: BLE001 -- infra error: every attempt on it is an error
        return _FirstRun(None, [], f"first run failed: {type(e).__name__}: {e}")


async def _attempt(plan: _Plan, sample: Sample, arm: str, repeat: int) -> Attempt:
    path = attempt_path(plan.runs_dir, plan.split, arm, sample.id, repeat)
    first = await _first_run(plan, sample)
    if first.report is None:
        attempt = _blank(sample, arm, repeat, "error", error=first.error)
    elif arm in LLM_ARMS:
        attempt = await _llm_attempt(plan, sample, arm, repeat, first, path)
    else:
        attempt = await _baseline_attempt(plan, sample, arm, repeat, first.report)
    _write(path, attempt)
    return attempt


async def _baseline_attempt(
    plan: _Plan, sample: Sample, arm: str, repeat: int, report: BehaviorReport
) -> Attempt:
    started = time.monotonic()
    rules_fired: list[str] = []
    try:
        if arm == "rules_only":
            rules_fired = plan.fired_rules(report)
            label = baselines.rules_only(report, plan.fired_rules)
        else:
            label = await asyncio.to_thread(plan.guarddog, sample)
    except Exception as e:  # noqa: BLE001 -- one failed scan must not stop the run
        return _blank(
            sample, arm, repeat, "error",
            error=f"{type(e).__name__}: {e}",
            seconds=time.monotonic() - started,
        )  # fmt: skip
    # The baselines are judged on their own: no hard-rule override of GuardDog.
    return _blank(
        sample, arm, repeat, _score(sample.label, label),
        label_raw=label, label_final=label, rules_fired=rules_fired,
        seconds=time.monotonic() - started,
    )  # fmt: skip


async def _llm_attempt(
    plan: _Plan, sample: Sample, arm: str, repeat: int, first: _FirstRun, path: Path
) -> Attempt:
    assert first.report is not None
    log_file = path.with_suffix(".jsonl")
    log_file.parent.mkdir(parents=True, exist_ok=True)
    log_file.unlink(missing_ok=True)  # the recorder appends; start each attempt clean
    runtime = plan.make_runtime()
    verdict: Verdict | None = None
    outcome: Outcome = "invalid"  # if the arm returns without a Verdict
    error: str | None = None
    with _trace_session(log_file):
        try:
            verdict = await plan.arm_functions[arm](
                sample, first.report, plan.sandbox, runtime
            )
        except TimeoutError as e:
            outcome, error = "timeout", str(e) or "deadline passed"
        except InvalidOutput as e:
            outcome, error = "invalid", str(e)
        except Exception as e:  # noqa: BLE001 -- BudgetExhausted or a bug: outcome error
            outcome, error = "error", f"{type(e).__name__}: {e}"
    label_raw = label_final = None
    findings_total = findings_valid = 0
    if not isinstance(verdict, Verdict):
        verdict = None
        error = error or "arm returned no Verdict"
    else:
        try:
            # Same check for every arm, while the sandbox that ran any follow-ups is
            # open.
            valid, _ = await asyncio.to_thread(
                plan.validate_findings, verdict.findings, plan.sandbox, [first.report]
            )
        except Exception as e:  # noqa: BLE001 -- keep the paid usage; no label
            outcome, error = "error", f"{type(e).__name__}: {e}"
        else:
            label_raw = verdict.label
            forced = baselines.forces_malicious(first.rules_fired)
            label_final = "Malicious" if forced else label_raw
            outcome = _score(sample.label, label_final)
            findings_total, findings_valid = len(verdict.findings), len(valid)
    usage = runtime.usage()  # after validation: the model was paid either way
    return Attempt(
        sample_id=sample.id,
        arm=arm,
        repeat=repeat,
        label_true=sample.label,
        label_raw=label_raw,
        label_final=label_final,
        outcome=outcome,
        verdict=verdict,
        rules_fired=first.rules_fired,
        requests=usage.requests,
        input_tokens=usage.input_tokens,
        output_tokens=usage.output_tokens,
        cost_usd=usage.cost_usd,
        seconds=usage.seconds,
        followup_runs=usage.followup_runs,
        findings_total=findings_total,
        findings_valid=findings_valid,
        llm_log_file=str(log_file),
        error=error,
        models_used=sorted(runtime.models_used),
    )


@contextmanager
def _trace_session(log_file: Path) -> Generator[None]:
    """A trace session recording to `log_file`.

    llm-compat reads LLM_RECORD_FILE once, when the session starts, and clients find
    the session through a context variable. So the variable is set only while the
    session starts, with no await in between: concurrent attempts each keep their own
    file and the process environment is left as it was.
    """
    with ExitStack() as stack:
        saved = {
            k: os.environ.pop(k, None) for k in ("LLM_RECORD_FILE", "LLM_REPLAY_FILE")
        }
        os.environ["LLM_RECORD_FILE"] = str(log_file)
        try:
            stack.enter_context(llm_compat.trace_session())
        finally:
            os.environ.pop("LLM_RECORD_FILE")
            os.environ.update({k: v for k, v in saved.items() if v is not None})
        yield


def _score(truth: Label, label: Label) -> Outcome:
    return "correct" if label == truth else "incorrect"


def _blank(
    sample: Sample,
    arm: str,
    repeat: int,
    outcome: Outcome,
    *,
    label_raw: Label | None = None,
    label_final: Label | None = None,
    rules_fired: list[str] | None = None,
    error: str | None = None,
    seconds: float = 0.0,
) -> Attempt:
    """An attempt with no verdict and no model use."""
    return Attempt(
        sample_id=sample.id,
        arm=arm,
        repeat=repeat,
        label_true=sample.label,
        label_raw=label_raw,
        label_final=label_final,
        outcome=outcome,
        verdict=None,
        rules_fired=rules_fired or [],
        requests=0,
        input_tokens=0,
        output_tokens=0,
        cost_usd=0.0,
        seconds=seconds,
        followup_runs=0,
        findings_total=0,
        findings_valid=0,
        llm_log_file=None,
        error=error,
    )


def _write(path: Path, attempt: Attempt) -> None:
    """Write atomically, so an interrupted run never leaves half a JSON file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(attempt.model_dump_json(indent=2) + "\n")
    tmp.replace(path)
