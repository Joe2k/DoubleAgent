"""Export four saved DoubleAgent cases, stage by stage, to site/cases.json.

Reads the saved attempts, their LLM logs and the cached sandbox runs; reruns the
evidence check and GuardDog (no model calls). Run in the VM:
`PYTHONHASHSEED=0 uv run --frozen python site/casefiles.py`.
"""

import argparse
import itertools
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from doubleagent.agents.evidence import MAX_RANGE_LINES, validate_findings
from doubleagent.eval import baselines, dataset, harness, metrics
from doubleagent.sandbox import canaries, report, runner
from doubleagent.sandbox.base import Sandbox
from doubleagent.sandbox.real import RealSandbox
from doubleagent.schemas import BehaviorReport, Finding, RunParams, Sample

# First line of each role's instructions. Order matters: single_agent's starts like
# the Investigator's, so it is checked first.
ROLES: list[tuple[str, str]] = [
    ("You decide whether one software package is Safe or Malicious from its", "Agent"),
    ("You read the source code", "Code Analyst"),
    ("You analyze the system-call", "Trace Analyst"),
    ("You read one sandbox run", "Log Reader"),
    ("You decide whether one software package", "Investigator"),
]


def role_of(instructions: str) -> str:
    for prefix, role in ROLES:
        if instructions.startswith(prefix):
            return role
    raise ValueError(f"unknown role: {instructions[:80]!r}")


@dataclass
class Call:
    """One logged model call: what was sent, the final reply items, and its cost."""

    role: str
    instructions: str
    input: list[dict]
    output: list[dict]
    cost: float


def _completed(body: str) -> dict:
    for line in body.splitlines():
        if not line.startswith("data:"):
            continue
        try:
            event = json.loads(line[5:])
        except json.JSONDecodeError:  # `data: [DONE]`
            continue
        if event.get("type") == "response.completed":
            return event["response"]
    raise ValueError("stream has no response.completed event")


def read_calls(log: Path) -> list[Call]:
    calls = []
    for line in log.read_text().splitlines():
        entry = json.loads(line)
        request, response = entry["request"], _completed(entry["body"])
        calls.append(
            Call(
                role=role_of(request["instructions"]),
                instructions=request["instructions"],
                input=request["input"],
                output=response["output"],
                cost=response.get("usage", {}).get("cost", 0),
            )
        )
    return calls


def stage_io(calls: list[Call]) -> dict:
    """One role's stage: its last call carries the whole conversation so far."""
    if not calls:
        return {"input": None, "output": [], "calls": 0, "cost": 0}
    for before, after in itertools.pairwise(calls):
        if after.input[: len(before.input)] != before.input:
            raise ValueError(
                f"{after.role}: a call starts a new conversation (follow-up run?)"
            )
    last = calls[-1]
    return {
        "input": {"instructions": last.instructions, "messages": last.input[:1]},
        "output": last.input[1:] + last.output,
        "calls": len(calls),
        "cost": sum(c.cost for c in calls),
    }


_REPORT_START = "Behavior report:\n<untrusted_data>\n"


def report_from(calls: list[Call]) -> dict:
    """The BehaviorReport JSON as the first prompt that carries it shows it."""
    for call in calls:
        for message in call.input[:1]:
            for part in message.get("content", []):
                text = part.get("text", "")
                if _REPORT_START in text:
                    rest = text.split(_REPORT_START, 1)[1]
                    return json.loads(rest.split("\n</untrusted_data>", 1)[0])
    raise ValueError("no call carries the behavior report")


def trace_excerpt(
    run_dir: Path, lines: set[int], context: int = 3, cap: int = 400
) -> list[str]:
    """Trace lines near the wanted ones, as `search_trace` shows them (`<run>:<n>: ...`)."""
    near = {n + d for n in lines for d in range(-context, context + 1)}
    out = []
    for number, raw in report.trace_rows(run_dir):
        if number in near and raw is not None:
            out.append(f"{run_dir.name}:{number}: {report._display_line(raw)}")
            if len(out) >= cap:
                break
    return out


def _lines(path: Path, last: int | None = None) -> list[str]:
    if not path.is_file():
        return []
    lines = path.read_text(errors="replace").splitlines()
    return lines[-last:] if last else lines


def sandbox_stage(run_dir: Path, trace_lines: set[int]) -> dict:
    phases = run_dir / "phases.json"
    return {
        "phases": json.loads(phases.read_text()) if phases.is_file() else {},
        "canaries": [*canaries.CANARY_FILES, *canaries.CANARY_ENV],
        "trace": trace_excerpt(run_dir, trace_lines),
        "stdout": _lines(run_dir / "stdout.log", 80),
        "stderr": _lines(run_dir / "stderr.log", 80),
        "dns": _lines(run_dir / "sink" / "dns.log"),
        "conn": _lines(run_dir / "sink" / "conn.log"),
    }


_TRACE_REF = re.compile(r"(.+):([1-9][0-9]*)(?:-([1-9][0-9]*))?")


def trace_lines_for(findings: list[dict], run_id: str) -> set[int]:
    wanted: set[int] = set()
    for f in findings:
        m = _TRACE_REF.fullmatch(f["ref"]) if f["ref_kind"] == "trace" else None
        if m and m[1] == run_id:
            first, last = int(m[2]), int(m[3] or m[2])
            wanted.update(
                range(first, last + 1) if last - first < MAX_RANGE_LINES else []
            )
    return wanted


def leaks(text: str, key: str | None, home: str = str(Path.home())) -> list[str]:
    """Which secret or host-path patterns occur in `text` (the key is named, never shown).
    The sandbox's own fake home is /home/dev; the exporting user's home is a host path."""
    checks = [
        ("sk-or-", "sk-or-" in text),
        ("key", bool(key) and key in text),
        ("/Users/", "/Users/" in text),
        ("home", len(home) > 1 and home in text),
    ]
    return [name for name, hit in checks if hit]


def check_each(findings: list[dict], sandbox: Sandbox, report: dict) -> list[bool]:
    """The real evidence check, one finding at a time: True when it is kept."""
    reports = [BehaviorReport.model_validate(report)]
    return [
        bool(validate_findings([Finding(**f)], sandbox, reports)[0]) for f in findings
    ]


def guarddog_result(
    sample: Sample,
    artifact: Path,
    run_container: Callable[[list[str]], str] = baselines._run_podman,
) -> dict:
    """GuardDog's raw JSON, label and version, from the same offline container the eval uses."""
    out = run_container(baselines.guarddog_command(sample, artifact))
    version = run_container(
        ["podman", "run", "--rm", "--network", "none", baselines.GUARDDOG_IMAGE]
        + ["guarddog", "--version"]
    )
    return {
        "label": baselines.parse_guarddog(out),
        "raw": json.loads(out),
        "version": version.strip(),
    }


ARMS = [
    "rules_only",
    "guarddog",
    "single_agent",
    "pipeline",
    "specialists",
    "followups",
]
AI_ARMS = ARMS[2:]
CASES = {
    "npm/ppt-creator-1.0.0": "Install hook mails out /etc/passwd.",
    "pypi/artifact-lab-3-package-b55680cd-0.1.1": "Install dumps your env vars.",
    "mcp/snippet-lint-mcp-0.4.2": "Lint tool leaks ~/.npmrc over DNS.",
    "skill/pptx": "Real slides skill. Clean.",
}
# Stage ids in order; a nested list runs in parallel.
CHAINS: dict[str, list] = {
    "rules_only": ["package", "sandbox", "report", "rules"],
    "guarddog": ["package", "guarddog"],
    "single_agent": [
        "package",
        "sandbox",
        "report",
        "agent",
        "evidence",
        "rules",
        "verdict",
    ],
    "pipeline": [
        "package",
        "sandbox",
        "report",
        "log",
        "investigator",
        "evidence",
        "rules",
        "verdict",
    ],
    "specialists": [
        "package",
        "sandbox",
        "report",
        ["code", "trace"],
        "investigator",
        "evidence",
        "rules",
        "verdict",
    ],
}
CHAINS["followups"] = CHAINS["specialists"]
STAGE_OF_ROLE = {
    "Agent": "agent",
    "Code Analyst": "code",
    "Trace Analyst": "trace",
    "Log Reader": "log",
    "Investigator": "investigator",
}
METADATA = {"package.json", "setup.py", "setup.cfg", "pyproject.toml", "SKILL.md"}


def package_stage(calls: list[Call]) -> dict:
    """The file list and the metadata file, as the first agent that read them saw them."""
    items = [i for c in calls for i in c.input + c.output]
    asked = {i["call_id"]: i for i in items if i.get("type") == "function_call"}
    files, reads = None, []
    for item in items:
        call = (
            asked.get(item.get("call_id", ""))
            if item.get("type") == "function_call_output"
            else None
        )
        if call is None:
            continue
        if call["name"] == "list_files" and files is None:
            files = item["output"]
        elif call["name"] == "read_file":
            reads.append(
                (json.loads(call["arguments"]).get("path", ""), item["output"])
            )
    meta = next(
        (r for r in reads if Path(r[0]).name in METADATA), reads[0] if reads else None
    )
    return {
        "files": files,
        "meta": {"path": meta[0], "text": meta[1]} if meta else None,
    }


def _flat(chain: list) -> list[str]:
    return [s for step in chain for s in (step if isinstance(step, list) else [step])]


def build_case(
    sample: Sample, attempts: dict[str, dict], runs_dir: Path, sandbox: Sandbox
) -> dict:
    """One case: shared stages (package, sandbox, report) plus each arm's own."""
    calls = {
        arm: read_calls(
            harness.attempt_path(runs_dir, "dev", arm, sample.id, 0).with_suffix(
                ".jsonl"
            )
        )
        for arm in attempts
        if arm in AI_ARMS
    }
    every_call = [c for arm_calls in calls.values() for c in arm_calls]
    report = report_from(every_call)
    run_id = f"{sample.sha256[:12]}-{RunParams().key()}"
    if report["run_id"] != run_id:
        raise ValueError(
            f"{sample.id}: prompt shows run {report['run_id']}, expected {run_id}"
        )
    findings = [
        f
        for a in attempts.values()
        if a.get("verdict")
        for f in a["verdict"]["findings"]
    ]
    arms = {}
    for arm, attempt in attempts.items():
        stages: dict[str, object] = {}
        if arm == "guarddog":
            stages["guarddog"] = guarddog_result(sample, runner.artifact_path(sample))
            if stages["guarddog"]["label"] != attempt["label_raw"]:
                raise ValueError(
                    f"{sample.id}/guarddog: rerun says {stages['guarddog']['label']}"
                )
        else:
            stages["rules"] = {
                "fired": attempt["rules_fired"],
                "label_raw": attempt["label_raw"],
                "label_final": attempt["label_final"],
            }
        for role, stage in STAGE_OF_ROLE.items():
            if stage in _flat(CHAINS[arm]):
                stages[stage] = stage_io([c for c in calls[arm] if c.role == role])
        verdict = attempt.get("verdict")
        if arm in AI_ARMS and verdict:
            kept = check_each(verdict["findings"], sandbox, report)
            if sum(kept) != attempt["findings_valid"]:
                raise ValueError(
                    f"{sample.id}/{arm}: rerun kept {sum(kept)}, attempt says {attempt['findings_valid']}"
                )
            stages["evidence"] = {"findings": verdict["findings"], "kept": kept}
            stages["verdict"] = verdict
        arms[arm] = {
            "label": attempt["label_final"],
            "correct": attempt["outcome"] == "correct",
            "confidence": verdict["confidence"] if verdict else None,
            "cost": attempt["cost_usd"],
            "seconds": attempt["seconds"],
            "calls": attempt["requests"],
            "findings_total": attempt.get("findings_total", 0),
            "findings_valid": attempt.get("findings_valid", 0),
            "rules_fired": attempt["rules_fired"],
            "chain": CHAINS[arm],
            "stages": stages,
        }
    return {
        "id": sample.id,
        "eco": sample.ecosystem,
        "name": sample.name,
        "version": sample.version,
        "truth": sample.label,
        "blurb": CASES.get(sample.id, ""),
        "stages": {
            "package": package_stage(every_call),
            "sandbox": sandbox_stage(
                runner.RUNS / run_id, trace_lines_for(findings, run_id)
            ),
            "report": report,
        },
        "arms": arms,
    }


def build_all(args: argparse.Namespace) -> list[dict]:
    samples = {s.id: s for s in dataset.load("dev", args.manifest_dir).samples}
    sandbox = RealSandbox(samples)
    cases = []
    for sample_id in CASES:
        attempts = {
            arm: json.loads(
                harness.attempt_path(args.runs, "dev", arm, sample_id, 0).read_text()
            )
            for arm in ARMS
        }
        cases.append(build_case(samples[sample_id], attempts, args.runs, sandbox))
    return cases


def results(split: str, runs_dir: Path, manifest_dir: Path) -> dict:
    """Every sample of a split with each arm's outcome per repeat (None when missing)."""
    samples = {s.id: s for s in dataset.load(split, manifest_dir).samples}
    attempts = metrics.load_attempts(split, runs_dir)
    repeats = max((a.repeat for a in attempts), default=-1) + 1
    outcomes = {s: {arm: [None] * repeats for arm in ARMS} for s in samples}
    for a in attempts:
        if a.sample_id not in outcomes:
            raise ValueError(
                f"attempt for {a.sample_id} is not in the {split} manifest"
            )
        outcomes[a.sample_id][a.arm][a.repeat] = a.outcome
    rows = [
        {
            "id": s.id,
            "eco": s.ecosystem,
            "name": s.name,
            "version": s.version,
            "truth": s.label,
            "arms": outcomes[s.id],
        }
        for s in samples.values()
    ]
    order = sorted(rows, key=lambda r: (r["truth"] != "Malicious", r["eco"], r["name"]))
    return {"split": split, "repeats": repeats, "arms": ARMS, "samples": order}


def _write(data: dict, out: Path) -> None:
    text = json.dumps(data, indent=1, ensure_ascii=False)
    if found := leaks(text, os.environ.get("OPENROUTER_API_KEY")):
        raise SystemExit(f"refusing to write {out}: found {', '.join(found)}")
    out.write_text(text + "\n")
    print(f"wrote {out} ({len(text) // 1024} KiB)")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--runs", type=Path, default=Path("runs"), help="holds dev/<arm>/ attempts"
    )
    parser.add_argument("--manifest-dir", type=Path, default=Path("data/manifests"))
    parser.add_argument(
        "--out", type=Path, default=Path(__file__).with_name("cases.json")
    )
    parser.add_argument(
        "--results-runs",
        type=Path,
        help="write only results.json from runs/test/ attempts here",
    )
    args = parser.parse_args(argv)
    if args.results_runs:
        data = results("test", args.results_runs, args.manifest_dir)
        _write(data, args.out.with_name("results.json"))
    else:
        _write({"cases": build_all(args)}, args.out)


if __name__ == "__main__":
    main()
