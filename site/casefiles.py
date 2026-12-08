"""Export the saved DoubleAgent case files, stage by stage, to site/cases.json.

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
from doubleagent.agents.graph import cut_quotes, without_sample_id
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


def sandbox_stage(run_dir: Path) -> dict:
    phases = run_dir / "phases.json"
    return {
        "phases": json.loads(phases.read_text()) if phases.is_file() else {},
        "canaries": [*canaries.CANARY_FILES, *canaries.CANARY_ENV],
        "stdout": _lines(run_dir / "stdout.log", 80),
        "stderr": _lines(run_dir / "stderr.log", 80),
        "dns": _lines(run_dir / "sink" / "dns.log"),
        "conn": _lines(run_dir / "sink" / "conn.log"),
    }


_TRACE_REF = re.compile(r"(.+):([1-9][0-9]*)(?:-([1-9][0-9]*))?")


def finding_context(f: dict, runs: Path) -> list[str]:
    """The trace lines around the one a trace finding cites, from the run it names."""
    m = _TRACE_REF.fullmatch(f["ref"]) if f["ref_kind"] == "trace" else None
    if not m:
        return []
    first, last = int(m[2]), int(m[3] or m[2])
    if last - first >= MAX_RANGE_LINES:
        return []
    return trace_excerpt(runs / m[1], set(range(first, last + 1)), context=2, cap=15)


def leaks(text: str, key: str | None, home: str = str(Path.home())) -> list[str]:
    """Which secret or host-path patterns occur in `text` (the key is named, never shown).
    The sandbox's own fake home is /home/dev; the exporting user's home is a host path."""
    checks = [
        ("sk-or-", "sk-or-" in text),
        ("key", bool(key) and key in text),
        ("/Users/", "/Users/" in text),
        ("\\Users\\", "\\Users\\" in text),  # a Windows path, as JSON escapes it
        ("home", len(home) > 1 and (home in text or json.dumps(home)[1:-1] in text)),
    ]
    return [name for name, hit in checks if hit]


_URL = re.compile(r"(?i)\b(h)tt(ps?)://([^\s/\"'\\<>)]+)")
# Bare hostnames: common web endings only, so index.js, lib.so, console.info stay.
_HOST = re.compile(r"(?i)\b((?:[a-z0-9-]+\.)+)(com|net|org|io|xyz|ru|cn|biz|pw|tk)\b")


def defang(s: str) -> str:
    """Break live URLs and hostnames (hxxp://, [.]) so the site serves no clickable IoCs."""
    s = _URL.sub(lambda m: f"{m[1]}xx{m[2]}://{m[3].replace('.', '[.]')}", s)
    return _HOST.sub(lambda m: m[1].replace(".", "[.]") + m[2], s)


def _defang_all(v: object) -> object:
    if isinstance(v, str):
        return defang(v)
    if isinstance(v, list):
        return [_defang_all(x) for x in v]
    if isinstance(v, dict):
        return {k: _defang_all(x) for k, x in v.items()}
    return v


def check_each(findings: list[dict], sandbox: Sandbox, report: dict) -> list[bool]:
    """The real evidence check, one finding at a time: True when it is kept."""
    reports = [BehaviorReport.model_validate(report)]
    return [
        bool(validate_findings([Finding(**f)], sandbox, reports)[0]) for f in findings
    ]


def checked(findings: list[dict], sandbox: Sandbox, report: dict) -> dict:
    """One evidence-check stage: each finding, whether it is kept, and its trace lines."""
    return {
        "findings": findings,
        "kept": check_each(findings, sandbox, report),
        "context": [finding_context(f, runner.RUNS) for f in findings],
    }


def _answer(call: Call, name: str) -> dict | None:
    for item in call.output:
        if item.get("type") == "function_call" and item.get("name") == name:
            return json.loads(item["arguments"])
    return None


def followup_request(call: Call) -> dict | None:
    """The Investigator's {reason, followup_run} when this call asks for a follow-up run."""
    choice = _answer(call, "InvestigatorChoice")
    return choice if choice and choice.get("followup_run") else None


def findings_of(call: Call) -> list[dict]:
    """An analyst's findings, from its final Findings answer."""
    return (_answer(call, "Findings") or {}).get("findings", [])


_PASSED = re.compile(
    r"Valid findings[^\n]*:\n<untrusted_data>\n(.*?)\n</untrusted_data>", re.DOTALL
)


def passed_findings(call: Call) -> list[dict]:
    """The checked findings an Investigator's prompt hands it."""
    text = "".join(
        p.get("text", "") for m in call.input[:1] for p in m.get("content", [])
    )
    m = _PASSED.search(text)
    if not m:
        raise ValueError(f"{call.role}: prompt has no valid findings")
    return json.loads(m[1])["findings"]


_LEFT = re.compile(r"Follow-up runs left: (\d+)")


def runs_left(call: Call) -> int | None:
    """How many follow-up runs an Investigator's prompt says are left (None: no follow-ups)."""
    text = "".join(
        p.get("text", "") for m in call.input[:1] for p in m.get("content", [])
    )
    m = _LEFT.search(text)
    return int(m[1]) if m else None


def _as_shown(findings: list[dict]) -> list[tuple]:
    return sorted((f["ref_kind"], f["ref"], f["quote"], f["claim"]) for f in findings)


def conversations(calls: list[Call]) -> list[tuple[str, int, list[Call]]]:
    """Each role's conversations in log order, with the round each starts in.

    A call that doesn't extend its role's previous call starts a new conversation; an
    Investigator call that asks for a follow-up run ends the round.
    """
    last: dict[str, list[Call]] = {}
    out: list[tuple[str, int, list[Call]]] = []
    number = 1
    for call in calls:
        conv = last.get(call.role)
        if conv and call.input[: len(conv[-1].input)] == conv[-1].input:
            conv.append(call)
        else:
            conv = last[call.role] = [call]
            out.append((call.role, number, conv))
        if followup_request(call):
            number += 1
    return out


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
# sample id -> (split, one-line story)
CASES = {
    "npm/ppt-creator-1.0.0": ("dev", "Install hook mails out /etc/passwd."),
    "pypi/artifact-lab-3-package-b55680cd-0.1.1": (
        "dev",
        "Install dumps your env vars.",
    ),
    "mcp/snippet-lint-mcp-0.4.2": ("dev", "Lint tool leaks ~/.npmrc over DNS."),
    "skill/pptx": ("dev", "Real slides skill. Clean."),
    "npm/chai-smart-assert-1.1.9": ("test", "Says Web3 test plugin. Hides a web call."),
}
# Each arm's first round, stage ids in order; a nested list runs in parallel.
FIRST_ROUND: dict[str, list] = {
    "rules_only": ["package", "sandbox", "report", "rules"],
    "guarddog": ["package", "guarddog"],
    "single_agent": ["package", "sandbox", "report", "agent"],
    "pipeline": ["package", "sandbox", "report", "log", "investigator"],
    "specialists": ["package", "sandbox", "report", ["code", "trace"], "check", "investigator"],
}  # fmt: skip
FIRST_ROUND["followups"] = FIRST_ROUND["specialists"]
FOLLOWUP_ROUND = ["sandbox", "report", "trace", "check", "investigator"]
FINAL = [["evidence", "rules"], "verdict"]  # both run after the AI answers
STAGE_OF_ROLE = {
    "Agent": "agent",
    "Code Analyst": "code",
    "Trace Analyst": "trace",
    "Log Reader": "log",
    "Investigator": "investigator",
}
ANALYSTS = {"Code Analyst", "Trace Analyst"}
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


def key(stage: str, number: int) -> str:
    """A stage's id in a round: round 1 keeps the plain id, later rounds add `@<n>`."""
    return stage if number == 1 else f"{stage}@{number}"


def rounds_for(arm: str, n: int) -> list[list]:
    rounds = [list(FIRST_ROUND[arm])]
    rounds += [[key(s, r) for s in FOLLOWUP_ROUND] for r in range(2, n + 1)]
    if arm in AI_ARMS:
        rounds[-1] += FINAL
    return rounds


def check_rounds(
    sample: Sample, convs: list, n: int, sandbox: Sandbox, report: dict
) -> dict:
    """The evidence check before each Investigator round, rerun one finding at a time; the
    kept findings so far must be exactly the ones the Investigator was shown."""
    out: dict = {}
    passed: list[Finding] = []
    for r in range(1, n + 1):
        found = [
            f
            for role, rr, cs in convs
            if rr == r and role in ANALYSTS
            for f in findings_of(cs[-1])
        ]
        stage = checked(found, sandbox, report)
        kept = [Finding(**f) for f, k in zip(found, stage["kept"], strict=True) if k]
        passed += cut_quotes(without_sample_id(kept, sample.id))
        [shown] = [
            cs[0] for role, rr, cs in convs if rr == r and role == "Investigator"
        ]
        if _as_shown([f.model_dump() for f in passed]) != _as_shown(
            passed_findings(shown)
        ):
            raise ValueError(
                f"{sample.id}: round {r} check kept {len(passed)} findings that differ "
                f"from the {len(passed_findings(shown))} the Investigator was shown"
            )
        out[key("check", r)] = {**stage, "passed": len(passed)}
    return out


def followup_round(sample: Sample, convs: list, r: int) -> dict:
    """Round r's follow-up run: what the Investigator asked for and what the run did."""
    [ask] = [
        followup_request(cs[-1])
        for role, rr, cs in convs
        if rr == r - 1 and role == "Investigator"
    ]
    traces = [cs for role, rr, cs in convs if rr == r and role == "Trace Analyst"]
    if ask is None or not traces:
        raise ValueError(f"{sample.id}: round {r} has no follow-up run to show")
    run = report_from(traces[0])
    want = f"{sample.sha256[:12]}-{RunParams.model_validate(run['params']).key()}"
    if run["run_id"] != want:
        raise ValueError(
            f"{sample.id}: round {r} shows run {run['run_id']}, not {want}"
        )
    return {
        key("sandbox", r): {**sandbox_stage(runner.RUNS / run["run_id"]), "asked": ask},
        key("report", r): run,
    }


def build_case(
    sample: Sample, attempts: dict[str, dict], logs: dict[str, Path], sandbox: Sandbox
) -> dict:
    """One case: shared stages (package, sandbox, report) plus each arm's own."""
    calls = {arm: read_calls(logs[arm]) for arm in attempts if arm in AI_ARMS}
    every_call = [c for arm_calls in calls.values() for c in arm_calls]
    report = report_from(every_call)
    run_id = f"{sample.sha256[:12]}-{RunParams().key()}"
    if report["run_id"] != run_id:
        raise ValueError(
            f"{sample.id}: prompt shows run {report['run_id']}, expected {run_id}"
        )
    arms = {}
    for arm, attempt in attempts.items():
        stages: dict[str, object] = {}
        n = 1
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
        verdict = attempt.get("verdict")
        if arm in AI_ARMS:
            convs = conversations(calls[arm])
            n = max((r for _, r, _ in convs), default=1)
            for role, r, cs in convs:
                stage = key(STAGE_OF_ROLE[role], r)
                if stage in stages:
                    raise ValueError(
                        f"{sample.id}/{arm}: two {role} conversations in round {r}"
                    )
                io = stage_io(cs)
                if role == "Investigator":
                    io["runs_left"] = runs_left(cs[0])
                stages[stage] = io
            if "check" in FIRST_ROUND[arm]:
                stages.update(check_rounds(sample, convs, n, sandbox, report))
            for r in range(2, n + 1):
                stages.update(followup_round(sample, convs, r))
        if arm in AI_ARMS and verdict:
            stages["evidence"] = checked(verdict["findings"], sandbox, report)
            kept = sum(stages["evidence"]["kept"])
            if kept != attempt["findings_valid"]:
                raise ValueError(
                    f"{sample.id}/{arm}: rerun kept {kept}, attempt says {attempt['findings_valid']}"
                )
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
            "rounds": rounds_for(arm, n),
            "stages": stages,
        }
    return {
        "id": sample.id,
        "eco": sample.ecosystem,
        "name": sample.name,
        "version": sample.version,
        "truth": sample.label,
        "blurb": CASES.get(sample.id, ("", ""))[1],
        "stages": {
            "package": package_stage(every_call),
            "sandbox": sandbox_stage(runner.RUNS / run_id),
            "report": report,
        },
        "arms": arms,
    }


def find_attempt(runs: list[Path], split: str, arm: str, sample_id: str) -> Path:
    """The first saved repeat-0 attempt among `runs`."""
    for d in runs:
        path = harness.attempt_path(d, split, arm, sample_id, 0)
        if path.is_file():
            return path
    raise FileNotFoundError(f"no {split}/{arm} attempt for {sample_id} in {runs}")


def build_all(args: argparse.Namespace) -> list[dict]:
    samples = {
        s.id: s
        for split in ("dev", "test")
        for s in dataset.load(split, args.manifest_dir).samples
    }
    sandbox = RealSandbox(samples)
    cases = []
    for sample_id, (split, _) in CASES.items():
        paths = {arm: find_attempt(args.runs, split, arm, sample_id) for arm in ARMS}
        attempts = {arm: json.loads(p.read_text()) for arm, p in paths.items()}
        logs = {arm: p.with_suffix(".jsonl") for arm, p in paths.items()}
        cases.append(build_case(samples[sample_id], attempts, logs, sandbox))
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
    text = json.dumps(_defang_all(data), indent=1, ensure_ascii=False)
    if found := leaks(text, os.environ.get("OPENROUTER_API_KEY")):
        raise SystemExit(f"refusing to write {out}: found {', '.join(found)}")
    out.write_text(text + "\n")
    print(f"wrote {out} ({len(text) // 1024} KiB)")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--runs",
        type=Path,
        nargs="+",
        default=[Path("runs")],
        help="dirs holding <split>/<arm>/ attempts; the first match wins",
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
