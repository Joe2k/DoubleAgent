import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[2] / "site"))

import casefiles
import pytest

from doubleagent.schemas import Outcome

SINGLE = (
    "You decide whether one software package is Safe or Malicious from its behavior."
)
INVESTIGATOR = (
    "You decide whether one software package is Safe or Malicious.\nUse the findings."
)


def _sse(*events: dict) -> str:
    return (
        "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
        + "data: [DONE]\n\n"
    )


def _line(seq: int, instructions: str, input: list, output: list, cost: float) -> str:
    body = _sse(
        {"type": "response.created", "response": {"output": []}},
        {
            "type": "response.completed",
            "response": {"output": output, "usage": {"cost": cost}},
        },
    )
    request = {"input": input, "instructions": instructions, "model": "m", "tools": []}
    return json.dumps({"kind": "stream", "seq": seq, "request": request, "body": body})


def _user(text: str) -> dict:
    return {"role": "user", "content": [{"type": "input_text", "text": text}]}


def test_role_of_checks_single_agent_before_investigator():
    assert casefiles.role_of(SINGLE) == "Agent"
    assert casefiles.role_of(INVESTIGATOR) == "Investigator"
    assert (
        casefiles.role_of("You read one sandbox run and list findings.") == "Log Reader"
    )
    with pytest.raises(ValueError):
        casefiles.role_of("Something else")


def test_read_calls_takes_output_and_cost_from_completed_event(tmp_path):
    output = [
        {"type": "message", "content": [{"type": "output_text", "text": "hi"}]},
        {"type": "function_call", "name": "list_files", "arguments": "{}"},
    ]
    log = tmp_path / "a.jsonl"
    log.write_text(_line(0, SINGLE, [_user("Package: x")], output, 0.001) + "\n")
    [call] = casefiles.read_calls(log)
    assert call.role == "Agent"
    assert len(call.output) == 2
    assert call.cost == 0.001
    assert call.input == [_user("Package: x")]


def test_stage_io_uses_last_call_conversation():
    first = casefiles.Call("Agent", SINGLE, [_user("p")], [{"type": "message"}], 0.1)
    tool = {"type": "function_call_output", "output": "files"}
    last = casefiles.Call(
        "Agent",
        SINGLE,
        [_user("p"), {"type": "message"}, tool],
        [{"type": "function_call"}],
        0.2,
    )
    io = casefiles.stage_io([first, last])
    assert io["input"] == {"instructions": SINGLE, "messages": [_user("p")]}
    assert io["output"] == [{"type": "message"}, tool, {"type": "function_call"}]
    assert io["calls"] == 2
    assert io["cost"] == pytest.approx(0.3)


def test_stage_io_of_no_calls_is_empty():
    assert casefiles.stage_io([]) == {
        "input": None,
        "output": [],
        "calls": 0,
        "cost": 0,
    }


def test_report_from_finds_report_in_any_call():
    report = {"run_id": "abc-def", "canary_hits": []}
    text = f"Package: x\n\nBehavior report:\n<untrusted_data>\n{json.dumps(report)}\n</untrusted_data>\nGo."
    calls = [
        casefiles.Call(
            "Code Analyst", "You read the source code", [_user("Package: x")], [], 0
        ),
        casefiles.Call(
            "Trace Analyst", "You analyze the system-call", [_user(text)], [], 0
        ),
    ]
    assert casefiles.report_from(calls) == report
    with pytest.raises(ValueError):
        casefiles.report_from(calls[:1])


RAW = Path(__file__).parents[1] / "fixtures" / "raw" / "benign"


def test_trace_excerpt_clips_at_trace_edges():
    from doubleagent.sandbox import report

    last = max(n for n, _ in report.trace_rows(RAW))
    got = casefiles.trace_excerpt(RAW, {1, last}, context=2)
    numbers = [int(line.split(":")[1]) for line in got]
    assert numbers == sorted(set(numbers))
    assert numbers == [1, 2, 3, last - 2, last - 1, last]
    assert got[0].startswith(f"{RAW.name}:1: ")
    assert len(casefiles.trace_excerpt(RAW, set(range(1, last)), cap=10)) == 10


def test_trace_lines_for_reads_single_and_range_refs():
    findings = [
        {"ref_kind": "trace", "ref": "abc-def:12", "quote": "x"},
        {"ref_kind": "trace", "ref": "abc-def:20-22", "quote": "x"},
        {"ref_kind": "trace", "ref": "other-run:5", "quote": "x"},
        {"ref_kind": "source", "ref": "index.js:3", "quote": "x"},
        {"ref_kind": "trace", "ref": "abc-def:junk", "quote": "x"},
        {"ref_kind": "trace", "ref": "abc-def:1-99999999", "quote": "x"},
    ]
    assert casefiles.trace_lines_for(findings, "abc-def") == {12, 20, 21, 22}


def test_sandbox_stage_tolerates_missing_sink_logs(tmp_path):
    import shutil

    run = tmp_path / RAW.name
    shutil.copytree(RAW, run)
    shutil.rmtree(run / "sink")
    (run / "stderr.log").unlink()
    stage = casefiles.sandbox_stage(run, {1})
    assert stage["dns"] == [] and stage["conn"] == [] and stage["stderr"] == []
    assert set(stage["phases"]) == {"install", "import", "execute"}
    assert "DA_TEST_TOKEN" in stage["canaries"]
    assert stage["trace"][0].startswith(f"{RAW.name}:1: ")


def test_leaks_finds_key_prefix_value_and_host_paths():
    home = "/home/me.linux"
    clean = "/home/dev/.npmrc /home/dev: user/home/system bdist.linux-aarch64"
    assert casefiles.leaks(clean, "secret123", home) == []
    text = "sk-or-v1-x secret123 /Users/me /home/me.linux/x"
    assert casefiles.leaks(text, "secret123", home) == [
        "sk-or-",
        "key",
        "/Users/",
        "home",
    ]
    assert casefiles.leaks("anything", None, home) == []


FAKE = Path(__file__).parents[1] / "fixtures" / "fake"


def test_check_each_marks_each_finding():
    from doubleagent.sandbox.fake import FakeSandbox
    from doubleagent.schemas import RunParams

    sandbox = FakeSandbox(FAKE)
    report = sandbox.run_sample("npm/npm-stealer", RunParams()).model_dump(mode="json")
    real = report["sensitive_reads"][0]
    findings = [
        {
            "claim": "reads",
            "ref_kind": "report",
            "ref": "sensitive_reads[0]",
            "quote": real,
        },
        {
            "claim": "reads",
            "ref_kind": "report",
            "ref": "sensitive_reads[0]",
            "quote": "made up",
        },
    ]
    assert casefiles.check_each(findings, sandbox, report) == [True, False]


def test_guarddog_result_keeps_raw_json_and_label(tmp_path):
    from doubleagent.schemas import Sample

    sample = Sample(
        id="npm/x-1.0.0", ecosystem="npm", name="x", version="1.0.0", label="Malicious",
        dataset="datadog", artifact="npm/x.tgz", sha256="0" * 64, language="js",
    )  # fmt: skip
    out = {
        "issues": 2,
        "errors": {},
        "results": {"npm-install-script": [{"location": "package.json"}]},
    }
    commands = []

    def run(command: list[str]) -> str:
        commands.append(command)
        return (
            "guarddog, version 2.6.0\n"
            if command[-1] == "--version"
            else json.dumps(out)
        )

    got = casefiles.guarddog_result(sample, tmp_path / "x.tgz", run_container=run)
    assert got["label"] == "Malicious"
    assert got["raw"]["results"] == out["results"]
    assert got["version"] == "guarddog, version 2.6.0"
    assert all("--network" in c and "none" in c for c in commands)


def _stealer() -> tuple:
    from doubleagent.sandbox.fake import FakeSandbox
    from doubleagent.schemas import RunParams, Sample

    report = (
        FakeSandbox(FAKE)
        .run_sample("npm/npm-stealer", RunParams())
        .model_dump(mode="json")
    )
    sample = Sample(
        id="npm/npm-stealer", ecosystem="npm", name="npm-stealer", version="1.0.0",
        label="Malicious", dataset="own", artifact="npm/x.tgz",
        sha256=report["run_id"][:12] + "0" * 52, language="js",
    )  # fmt: skip
    return report, sample


def test_build_case_raises_when_rerun_disagrees(tmp_path):
    from doubleagent.sandbox.fake import FakeSandbox

    report, sample = _stealer()
    finding = {
        "claim": "c",
        "ref_kind": "report",
        "ref": "sensitive_reads[0]",
        "quote": "made up",
    }
    verdict = {
        "label": "Malicious",
        "confidence": 0.9,
        "findings": [finding],
        "explanation": "e",
    }
    prompt = f"Package: x\nBehavior report:\n<untrusted_data>\n{json.dumps(report)}\n</untrusted_data>"
    call = {
        "type": "function_call",
        "name": "Verdict",
        "arguments": json.dumps(verdict),
    }
    (tmp_path / "dev" / "single_agent" / "npm").mkdir(parents=True)
    log = tmp_path / "dev" / "single_agent" / "npm" / "npm-stealer.0.jsonl"
    log.write_text(_line(0, SINGLE, [_user(prompt)], [call], 0.01) + "\n")
    attempt = {
        "outcome": "correct", "label_raw": "Malicious", "label_final": "Malicious",
        "verdict": verdict, "rules_fired": [], "requests": 1, "cost_usd": 0.01,
        "seconds": 3.0, "findings_total": 1, "findings_valid": 1, "followup_runs": 0,
    }  # fmt: skip
    with pytest.raises(ValueError, match="npm/npm-stealer/single_agent: rerun kept 0"):
        casefiles.build_case(
            sample, {"single_agent": attempt}, tmp_path, FakeSandbox(FAKE)
        )


def test_main_refuses_output_with_a_host_path(tmp_path, monkeypatch):
    monkeypatch.setattr(
        casefiles, "build_all", lambda args: [{"x": "/Users/someone/run"}]
    )
    out = tmp_path / "cases.json"
    with pytest.raises(SystemExit, match="/Users/"):
        casefiles.main(["--out", str(out)])
    assert not out.exists()


def _manifest(tmp_path: Path, *samples) -> Path:
    from doubleagent.schemas import Manifest

    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "test.json").write_text(
        Manifest(split="test", seed=0, samples=list(samples)).model_dump_json()
    )
    return tmp_path


def _attempt(runs: Path, sample, arm: str, repeat: int, outcome: Outcome) -> None:
    from doubleagent.eval import harness
    from doubleagent.schemas import Attempt

    path = harness.attempt_path(runs, "test", arm, sample.id, repeat)
    path.parent.mkdir(parents=True, exist_ok=True)
    attempt = Attempt(
        sample_id=sample.id, arm=arm, repeat=repeat, label_true=sample.label,
        label_raw=None, label_final=None, outcome=outcome, verdict=None, rules_fired=[],
        requests=0, input_tokens=0, output_tokens=0, cost_usd=0.0, seconds=0.0, followup_runs=0,
        findings_total=0, findings_valid=0, llm_log_file=None, error=None,
    )  # fmt: skip
    path.write_text(attempt.model_dump_json())


def test_results_lists_every_repeat_per_arm(tmp_path):
    _, sample = _stealer()
    manifests = _manifest(tmp_path / "m", sample)
    runs = tmp_path / "runs"
    _attempt(runs, sample, "single_agent", 0, "correct")
    _attempt(runs, sample, "single_agent", 2, "incorrect")
    _attempt(runs, sample, "guarddog", 0, "correct")
    got = casefiles.results("test", runs, manifests)
    assert got["repeats"] == 3
    [row] = got["samples"]
    assert (row["id"], row["eco"], row["name"], row["truth"]) == (
        "npm/npm-stealer", "npm", "npm-stealer", "Malicious",
    )  # fmt: skip
    assert row["arms"]["single_agent"] == ["correct", None, "incorrect"]
    assert row["arms"]["guarddog"] == ["correct", None, None]
    assert row["arms"]["pipeline"] == [None, None, None]


def test_results_refuses_unknown_sample(tmp_path):
    _, sample = _stealer()
    other = sample.model_copy(update={"id": "npm/other"})
    runs = tmp_path / "runs"
    _attempt(runs, other, "single_agent", 0, "correct")
    with pytest.raises(ValueError, match="npm/other"):
        casefiles.results("test", runs, _manifest(tmp_path / "m", sample))


def test_stage_io_refuses_calls_that_restart_the_conversation():
    first = casefiles.Call(
        "Trace Analyst", "t", [_user("p"), {"type": "message"}], [], 0.1
    )
    fresh = casefiles.Call("Trace Analyst", "t", [_user("follow-up run")], [], 0.1)
    with pytest.raises(ValueError, match="Trace Analyst"):
        casefiles.stage_io([first, fresh])
