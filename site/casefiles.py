"""Export four saved DoubleAgent cases, stage by stage, to site/cases.json.

Reads the saved attempts, their LLM logs and the cached sandbox runs; reruns the
evidence check and GuardDog (no model calls). Run in the VM:
`PYTHONHASHSEED=0 uv run --frozen python site/casefiles.py`.
"""

import json
from dataclasses import dataclass
from pathlib import Path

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
