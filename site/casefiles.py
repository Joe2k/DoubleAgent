"""Export four saved DoubleAgent cases, stage by stage, to site/cases.json.

Reads the saved attempts, their LLM logs and the cached sandbox runs; reruns the
evidence check and GuardDog (no model calls). Run in the VM:
`PYTHONHASHSEED=0 uv run --frozen python site/casefiles.py`.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path

from doubleagent.agents.evidence import MAX_RANGE_LINES, validate_findings
from doubleagent.eval import baselines
from doubleagent.sandbox import canaries, report
from doubleagent.sandbox.base import Sandbox
from doubleagent.schemas import BehaviorReport, Finding, Sample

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


def leaks(text: str, key: str | None) -> list[str]:
    """Which secret or host-path patterns occur in `text` (the key is named, never shown).
    /home/dev is the sandbox's own fake home; any other /home/ is a host or VM path."""
    checks = [
        ("sk-or-", "sk-or-" in text),
        ("key", bool(key) and key in text),
        ("/Users/", "/Users/" in text),
        ("/home/", re.search(r"/home/(?!dev/)", text) is not None),
    ]
    return [name for name, hit in checks if hit]


def check_each(findings: list[dict], sandbox: Sandbox, report: dict) -> list[bool]:
    """The real evidence check, one finding at a time: True when it is kept."""
    reports = [BehaviorReport.model_validate(report)]
    return [
        bool(validate_findings([Finding(**f)], sandbox, reports)[0]) for f in findings
    ]


def guarddog_result(
    sample: Sample, artifact: Path, run_container=baselines._run_podman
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
