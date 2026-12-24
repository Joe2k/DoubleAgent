"""`doubleagent check`: judge named packages live with one arm, narrating each step.

Runs the eval harness on a throwaway manifest and runs dir, so no saved verdict is
reused. The sandbox run comes from the run cache unless `fresh`. Narration hooks onto
each agent the runtime creates (start, every tool call, what it hands on), a sandbox
wrapper (each run and what it saw) and the harness's final evidence check.
"""

import asyncio
import json
import logging
import sys
import tempfile
import textwrap
import time
from collections.abc import Coroutine, Sequence
from pathlib import Path
from typing import Any, TextIO

from pydantic import BaseModel
from strands import Agent
from strands.hooks import (
    AfterInvocationEvent,
    BeforeInvocationEvent,
    BeforeToolCallEvent,
)
from strands.models import Model

from doubleagent.agents.prompts import Findings
from doubleagent.eval import dataset, harness
from doubleagent.install import registry
from doubleagent.runtime import Runtime
from doubleagent.sandbox import runner
from doubleagent.sandbox.base import MAX_READ_LINES, Sandbox
from doubleagent.sandbox.paths import scratch_dir
from doubleagent.sandbox.real import RealSandbox
from doubleagent.schemas import (
    Attempt,
    BehaviorReport,
    Finding,
    Manifest,
    RunParams,
    Sample,
    Verdict,
)

ROLES = {
    "trace_analyst": "Trace Analyst",
    "code_analyst": "Code Analyst",
    "log_reader": "Log Reader",
    "investigator": "Investigator",
    "single_agent": "Agent",
}


REGISTRY_PREFIXES = ("npm:", "pypi:")


def find_samples(names: list[str], manifests: list[Manifest]) -> list[Sample]:
    """Each name's sample: an exact id, or the one sample with that name."""
    picked = []
    for name in names:
        hits = {s.id: s for m in manifests for s in m.samples if name in (s.id, s.name)}
        if len(hits) != 1:
            found = ", ".join(sorted(hits)) if hits else "no sample"
            raise ValueError(f"{name!r}: {found}; pass one id")
        picked.extend(hits.values())
    return picked


def resolve(names: list[str], manifests: list[Manifest]) -> list[Sample]:
    """Each name's sample: `npm:`/`pypi:` names are downloaded, others are dataset names."""
    picked = []
    for name in names:
        if name.startswith(REGISTRY_PREFIXES):
            picked.append(registry.fetch(registry.parse_spec(name), runner.SAMPLES))
        else:
            picked.extend(find_samples([name], manifests))
    return picked


def tool_line(name: str, args: dict[str, Any]) -> str:
    """What one agent tool call does, in plain words ("" for submitting its answer)."""
    if name[:1].isupper():  # the answer tool, named after its output model
        return ""
    match name:
        case "search_trace":
            return f"searches the trace for  {args.get('pattern', '')}"
        case "search_source":
            return f"searches the source for  {args.get('pattern', '')}"
        case "read_file":
            return f"reads  {args.get('path', '')}"
        case "list_files":
            return "lists the package's files"
    return f"calls {name}"


def _n(count: int, word: str) -> str:
    return f"{count} {word}" + ("" if count == 1 else "s")


def findings_given(messages: Any) -> int:
    """How many findings the Investigator's prompt hands it (each has a "claim")."""
    return sum(
        block.get("text", "").count('"claim"')
        for message in messages or []
        for block in message.get("content", [])
    )


def output_line(out: BaseModel | None) -> str:
    """What an agent handed on: findings, a verdict, or a follow-up request."""
    if isinstance(out, Verdict):
        return f"decides  {out.label.upper()} (confidence {out.confidence:.2f})"
    if getattr(out, "followup_run", None) is not None:
        reason = textwrap.shorten(getattr(out, "reason", ""), 80, placeholder=" ...")
        return f"asks for a follow-up run: {reason}"
    if isinstance(verdict := getattr(out, "verdict", None), Verdict):
        return output_line(verdict)
    if isinstance(findings := getattr(out, "findings", None), list):
        return f"hands on {_n(len(findings), 'finding')}"
    return "finished without a valid answer"


def report_line(report: BehaviorReport) -> str:
    """One line on what a sandbox run saw."""
    hosts = sorted({f"{n.dns or n.sni or n.dst}:{n.port}" for n in report.network})
    parts = [
        f"{len(report.processes)} processes, {report.trace_lines} trace lines",
        "network: " + (", ".join(hosts[:3]) if hosts else "none"),
    ]
    if report.sensitive_reads:
        parts.append("sensitive reads: " + ", ".join(report.sensitive_reads[:3]))
    if report.canary_hits:
        parts.append(f"planted secrets seen leaving: {len(report.canary_hits)}")
    return "; ".join(parts)


def describe(sample: Sample, attempt: Attempt) -> str:
    """A few plain lines on one verdict."""
    head = f"{sample.name} {sample.version} ({sample.ecosystem})"
    if attempt.label_final is None:
        return f"{head}\n  no verdict   {attempt.outcome}: {attempt.error}\n"
    verdict = f"  verdict      {attempt.label_final.upper()}"
    if sample.dataset != "registry":  # a registry sample has no known true label
        mark = "right" if attempt.outcome == "correct" else "wrong"
        verdict += f"   truth {attempt.label_true.upper()}  ->  {mark}"
    lines = [head, verdict]
    if attempt.rules_fired:
        lines.append(f"  hard rules   {', '.join(attempt.rules_fired)}")
    if v := attempt.verdict:
        why = textwrap.wrap(v.explanation, 76, max_lines=3, placeholder=" ...")
        lines += [f"  {'why' if i == 0 else '':<13}{w}" for i, w in enumerate(why)]
        lines.append(
            f"  evidence     {attempt.findings_valid} of {attempt.findings_total}"
            " quotes check out"
        )
        lines += [
            f"               - {textwrap.shorten(f.claim, 72, placeholder=' ...')}"
            for f in v.findings[:3]
        ]
    lines.append(
        f"  took         {attempt.seconds:.0f} s, ${attempt.cost_usd:.3f}, "
        f"{attempt.requests} model calls"
    )
    return "\n".join(lines) + "\n"


class Narrator:
    """Prints `[  12s] Who           what`, and a dot line when quiet for 10 s."""

    def __init__(self, out: TextIO | None = None) -> None:
        self.out = out or sys.stdout
        self.started = self.last = time.monotonic()

    def say(self, who: str, what: str) -> None:
        if not what:
            return
        self.last = time.monotonic()
        line = f"[{self.last - self.started:4.0f}s] {who:<16}{what}"
        print(line, file=self.out, flush=True)

    async def keep_alive(self) -> None:
        while True:
            await asyncio.sleep(1)
            if time.monotonic() - self.last >= 10:
                self.say("", "...")


class NarratedSandbox:
    """A sandbox that says what each run does and saw; everything else passes through."""

    def __init__(self, inner: Sandbox, narrator: Narrator) -> None:
        self.inner, self.narrator = inner, narrator

    def run_sample(self, sample_id: str, params: RunParams) -> BehaviorReport:
        name = sample_id.split("/", 1)[-1]
        changed = params.model_dump(mode="json", exclude_defaults=True)
        if changed:
            what = f"re-runs {name} with {json.dumps(changed)}"
        else:
            what = f"runs {name}: install, import, execute under strace, fake internet only"
        self.narrator.say("Sandbox", what)
        started = time.monotonic()
        report = self.inner.run_sample(sample_id, params)
        took = time.monotonic() - started
        # Only the time tells a cached run from a real one.
        when = "recorded run, reused" if took < 1 else f"{took:.0f} s"
        self.narrator.say("Sandbox", f"{report_line(report)}  ({when})")
        return report

    def search_trace(self, run_id: str, pattern: str) -> list[str]:
        return self.inner.search_trace(run_id, pattern)

    def list_files(self, sample_id: str) -> list[str]:
        return self.inner.list_files(sample_id)

    def read_file(
        self, sample_id: str, path: str, start: int = 1, end: int = MAX_READ_LINES
    ) -> str:
        return self.inner.read_file(sample_id, path, start, end)

    def search_source(self, sample_id: str, pattern: str) -> list[str]:
        return self.inner.search_source(sample_id, pattern)

    def mcp_tool_list(self, sample_id: str) -> str:
        return self.inner.mcp_tool_list(sample_id)


def narrated_runtime(narrator: Narrator, checked: bool) -> type[Runtime]:
    """A Runtime whose agents say when they start, each tool call, and their answer.

    With `checked` (arms whose evidence check runs before the Investigator) it also
    says how many of the analysts' findings the check kept.
    """

    class NarratedRuntime(Runtime):
        handed = 0  # findings the analysts handed on so far, for this verdict
        last_check: tuple[int, int] | None = None  # (kept, handed) last narrated

        def agent(
            self,
            name: str,
            system_prompt: str,
            *,
            model_size: str,
            tools: Sequence[Any] = (),
            structured_output_model: type[BaseModel] | None = None,
            model: Model | None = None,
        ) -> Agent:
            agent = super().agent(
                name,
                system_prompt,
                model_size=model_size,
                tools=tools,
                structured_output_model=structured_output_model,
                model=model,
            )
            who = ROLES.get(name, name)

            def started(event: BeforeInvocationEvent) -> None:
                if who != "Investigator":
                    narrator.say(who, "starts")
                    return
                given = findings_given(event.messages)
                # A retried Investigator sees the same findings: no new check ran.
                if checked and (given, self.handed) != self.last_check:
                    later = "" if self.last_check is None else " so far"
                    kept = f"keeps {given} of {_n(self.handed, 'finding')}{later}"
                    narrator.say("Evidence check", kept)
                    self.last_check = (given, self.handed)
                narrator.say(who, f"starts with {_n(given, 'finding')}")

            def tool(event: BeforeToolCallEvent) -> None:
                use = event.tool_use
                narrator.say(who, tool_line(use["name"], dict(use.get("input") or {})))

            def done(event: AfterInvocationEvent) -> None:
                out = event.result.structured_output if event.result else None
                if isinstance(out, Findings):
                    self.handed += len(out.findings)
                narrator.say(who, output_line(out))

            agent.add_hook(started, BeforeInvocationEvent)
            agent.add_hook(tool, BeforeToolCallEvent)
            agent.add_hook(done, AfterInvocationEvent)
            return agent

    return NarratedRuntime


def finish(work: Coroutine[Any, Any, list[Attempt]]) -> tuple[list[Attempt], bool]:
    """Run `work`; a budget-guard stop keeps the verdicts that finished (and says so)."""
    try:
        return asyncio.run(work), False
    except harness.BudgetGuardStop as e:
        return e.attempts, True


def load_manifests() -> list[Manifest]:
    """Every dataset split whose manifest file exists."""
    return [
        dataset.load(split)
        for split in ("dev", "test", "redteam")
        if (dataset.MANIFEST_DIR / f"{split}.json").exists()
    ]


def judge(
    samples: list[Sample],
    arm: str,
    budget: float,
    fresh: bool,
    out: TextIO | None = None,
) -> list[Attempt]:
    """Judge `samples` with `arm`; narration, verdicts and a budget stop go to `out`."""
    out = out or sys.stdout
    picked = {s.id: s for s in samples}
    logging.disable(logging.WARNING)  # library chatter; errors still show
    narrator = Narrator(out)
    check = harness.load_function(harness.VALIDATE_FINDINGS)

    def final_check(
        findings: list[Finding], sandbox: Sandbox, reports: list[BehaviorReport]
    ) -> Any:
        valid, *rest = check(findings, sandbox, reports)
        narrator.say(
            "Final check", f"{len(valid)} of {len(findings)} verdict quotes are there"
        )
        return (valid, *rest)

    cache = runner.RUNS
    with tempfile.TemporaryDirectory(prefix="da-check-", dir=scratch_dir()) as tmp:
        work_dir = Path(tmp)
        if fresh:  # an empty run cache: the sandbox really runs
            runner.RUNS = work_dir / "sandbox"
            runner.RUNS.mkdir()
        manifest = Manifest(split="dev", seed=0, samples=list(picked.values()))
        (work_dir / "dev.json").write_text(manifest.model_dump_json())
        names = ", ".join(s.name for s in picked.values())
        print(f"Judging {names} with {arm}.\n", file=out)
        with RealSandbox(picked) as real:

            async def work() -> list[Attempt]:
                alive = asyncio.create_task(narrator.keep_alive())
                try:
                    return await harness.run(
                        "dev",
                        [arm],
                        concurrency=1,  # one at a time: narration lines never mix
                        budget_usd=budget,
                        sandbox=NarratedSandbox(real, narrator),
                        validate_findings=final_check,
                        manifest_dir=work_dir,
                        runs_dir=work_dir,
                        make_runtime=narrated_runtime(
                            narrator, checked=arm in ("specialists", "followups")
                        ),
                    )
                finally:
                    alive.cancel()

            try:
                attempts, stopped = finish(work())
            finally:
                runner.RUNS = cache
    print(file=out)
    for attempt in attempts:
        print(describe(picked[attempt.sample_id], attempt), file=out)
    if stopped:
        print(f"Stopped early: the rest would pass the ${budget:.2f} budget.", file=out)
    return attempts


def run(names: list[str], arm: str, budget: float, fresh: bool) -> None:
    """Judge `names` with `arm`, narrating; raises ValueError on an unknown name."""
    judge(resolve(names, load_manifests()), arm, budget, fresh)
