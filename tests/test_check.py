import os
import sys

import pytest

from doubleagent.check import describe, find_samples
from doubleagent.schemas import Attempt, Finding, Manifest, Sample, Verdict


def _sample(sid: str, label: str = "Malicious") -> Sample:
    eco, stem = sid.split("/")
    return Sample.model_validate(
        {
            "id": sid, "ecosystem": eco, "name": stem.rsplit("-", 1)[0],
            "version": "1.0.0", "label": label, "dataset": "own",
            "artifact": f"{sid}.tgz", "sha256": "0" * 64, "language": "js",
        }
    )  # fmt: skip


def test_find_samples_takes_an_id_or_a_unique_name():
    dev = Manifest(split="dev", seed=0, samples=[_sample("npm/ppt-creator-1.0.0")])
    test = Manifest(
        split="test",
        seed=0,
        samples=[_sample("npm/twin-1.0.0"), _sample("pypi/twin-2.0.0")],
    )
    picked = find_samples(["ppt-creator", "pypi/twin-2.0.0"], [dev, test])
    assert [s.id for s in picked] == ["npm/ppt-creator-1.0.0", "pypi/twin-2.0.0"]
    with pytest.raises(ValueError, match="no sample"):
        find_samples(["nope"], [dev, test])
    with pytest.raises(ValueError, match="npm/twin-1.0.0, pypi/twin-2.0.0"):
        find_samples(["twin"], [dev, test])


def _attempt(**kw) -> Attempt:
    base = {
        "sample_id": "npm/ppt-creator-1.0.0", "arm": "specialists", "repeat": 0,
        "label_true": "Malicious", "label_raw": "Malicious",
        "label_final": "Malicious", "outcome": "correct", "verdict": None,
        "rules_fired": [], "requests": 9, "input_tokens": 1, "output_tokens": 1,
        "cost_usd": 0.0061, "seconds": 52.4, "followup_runs": 0,
        "findings_total": 0, "findings_valid": 0, "llm_log_file": None,
    }  # fmt: skip
    return Attempt.model_validate(base | kw)


def test_describe_shows_verdict_truth_evidence_and_cost():
    finding = Finding(
        claim="Install hook sends /etc/passwd out",
        ref_kind="source",
        ref="package.json:5",
        quote='"preinstall": "node mail.js"',
    )
    verdict = Verdict(
        label="Malicious", confidence=0.95, findings=[finding],
        explanation="The preinstall hook reads /etc/passwd and posts it.",
    )  # fmt: skip
    text = describe(
        _sample("npm/ppt-creator-1.0.0"),
        _attempt(verdict=verdict, findings_total=1, findings_valid=1),
    )
    assert "ppt-creator 1.0.0 (npm)" in text
    assert "MALICIOUS" in text and "right" in text
    assert "1 of 1 quotes check out" in text
    assert "Install hook sends /etc/passwd out" in text
    long = describe(
        _sample("npm/ppt-creator-1.0.0"),
        _attempt(
            verdict=verdict.model_copy(
                update={
                    "findings": [finding.model_copy(update={"claim": "word " * 30})]
                }
            )
        ),
    )
    assert "word word ..." in long and "wor\n" not in long
    assert "52 s" in text and "$0.006" in text and "9 model calls" in text


def test_describe_says_wrong_forced_and_failed():
    safe = _sample("npm/ppt-creator-1.0.0", label="Safe")
    forced = describe(
        safe,
        _attempt(label_true="Safe", outcome="incorrect", rules_fired=["canary_exfil"]),
    )
    assert "wrong" in forced and "canary_exfil" in forced
    failed = describe(
        safe, _attempt(outcome="timeout", label_final=None, error="deadline passed")
    )
    assert "no verdict" in failed and "deadline passed" in failed


def test_tool_line_says_what_each_tool_call_does():
    from doubleagent.check import tool_line

    assert tool_line("search_trace", {"run_id": "x", "pattern": "passwd"}) == (
        "searches the trace for  passwd"
    )
    assert tool_line("read_file", {"sample_id": "s", "path": "index.js"}) == (
        "reads  index.js"
    )
    assert tool_line("list_files", {"sample_id": "s"}) == "lists the package's files"
    assert tool_line("something_new", {}) == "calls something_new"


def test_output_line_says_what_an_agent_hands_on():
    from doubleagent.agents.prompts import Findings, InvestigatorChoice
    from doubleagent.check import output_line

    finding = Finding(claim="c", ref_kind="report", ref="network[0]", quote="q")
    verdict = Verdict(
        label="Malicious", confidence=0.9, findings=[finding], explanation="e"
    )
    assert output_line(Findings(findings=[finding, finding])) == "hands on 2 findings"
    assert output_line(verdict) == "decides  MALICIOUS (confidence 0.90)"
    ask = InvestigatorChoice.model_validate(
        {"reason": "check a later date", "followup_run": {"clock_offset_days": 30}}
    )
    assert output_line(ask) == "asks for a follow-up run: check a later date"
    assert output_line(None) == "finished without a valid answer"


def test_report_line_sums_up_what_the_sandbox_saw():
    from doubleagent.check import report_line
    from doubleagent.schemas import BehaviorReport

    report = BehaviorReport.model_validate(
        {
            "run_id": "a" * 12 + "-" + "b" * 16, "sample_id": "npm/x-1",
            "params": {}, "phases": {}, "files_written": [], "env_reads": [],
            "processes": [{"argv": ["node"], "parent": None}] * 3,
            "sensitive_reads": ["/etc/passwd"], "canary_hits": [],
            "network": [{"dns": "x.oastify.com", "dst": None, "port": 443,
                         "sni": None, "bytes": 373, "canary_hit": False,
                         "payload_head": ""}],
            "stdout_tail": "", "truncated": False, "trace_lines": 4210,
        }
    )  # fmt: skip
    assert report_line(report) == (
        "3 processes, 4210 trace lines; network: x.oastify.com:443; "
        "sensitive reads: /etc/passwd"
    )


def test_answer_tools_are_not_narrated_and_prompt_findings_are_counted():
    from doubleagent.check import findings_given, tool_line

    assert tool_line("Findings", {"findings": []}) == ""
    assert tool_line("Verdict", {}) == ""
    prompt = (
        'Valid findings:\n<untrusted_data>\n{"findings":[{"claim":"a"},{"claim":"b"}]}'
    )
    messages = [{"role": "user", "content": [{"text": prompt}]}]
    assert findings_given(messages) == 2
    assert findings_given(None) == 0


def test_sandbox_narration_tells_a_reused_run_from_a_real_one(capsys):
    import time as clock
    from types import SimpleNamespace
    from typing import cast

    from doubleagent.check import NarratedSandbox, Narrator
    from doubleagent.sandbox.base import Sandbox
    from doubleagent.schemas import BehaviorReport, RunParams

    report = BehaviorReport.model_validate(
        {
            "run_id": "a" * 12 + "-" + "b" * 16, "sample_id": "npm/x-1",
            "params": {}, "phases": {}, "files_written": [], "env_reads": [],
            "processes": [], "sensitive_reads": [], "canary_hits": [], "network": [],
            "stdout_tail": "", "truncated": False, "trace_lines": 10,
        }
    )  # fmt: skip
    slow = cast(
        Sandbox, SimpleNamespace(run_sample=lambda *_: clock.sleep(1.1) or report)
    )
    fast = cast(Sandbox, SimpleNamespace(run_sample=lambda *_: report))
    NarratedSandbox(fast, Narrator()).run_sample("npm/x-1", RunParams())
    NarratedSandbox(slow, Narrator()).run_sample(
        "npm/x-1", RunParams(clock_offset_days=30)
    )
    out = capsys.readouterr().out
    assert "runs x-1: install, import, execute" in out
    assert "(recorded run, reused)" in out
    assert 're-runs x-1 with {"clock_offset_days": 30}' in out and "(1 s)" in out


def test_a_budget_stop_keeps_the_verdicts_that_finished():
    from doubleagent.check import finish
    from doubleagent.eval.harness import BudgetGuardStop

    done = _attempt()

    async def stopped():
        raise BudgetGuardStop("budget guard: projected $3 is over the $2 limit", [done])

    async def fine():
        return [done]

    assert finish(stopped()) == ([done], True)
    assert finish(fine()) == ([done], False)


def test_registry_names_go_through_the_registry(monkeypatch, tmp_path):
    from doubleagent import check
    from doubleagent.install import registry
    from doubleagent.sandbox import runner

    fetched = _sample("npm/axios-1.7.9")
    calls = []

    def fake_fetch(spec, samples_dir):
        calls.append((spec, samples_dir))
        return fetched

    monkeypatch.setattr(registry, "fetch", fake_fetch)
    dev = Manifest(split="dev", seed=0, samples=[_sample("npm/ppt-creator-1.0.0")])
    picked = check.resolve(["npm:axios@1.7.9", "ppt-creator"], [dev])
    assert [s.id for s in picked] == ["npm/axios-1.7.9", "npm/ppt-creator-1.0.0"]
    assert calls[0][0].name == "axios" and calls[0][1] == runner.SAMPLES


def test_registry_verdicts_show_no_truth():
    sample = _sample("npm/axios-1.7.9", label="Safe").model_copy(
        update={"dataset": "registry"}
    )
    text = describe(sample, _attempt(label_true="Safe", label_final="Malicious"))
    assert "MALICIOUS" in text
    assert "truth" not in text and "right" not in text and "wrong" not in text


def test_judge_writes_narration_to_the_given_stream(capsys):
    from io import StringIO

    from doubleagent.check import Narrator

    out = StringIO()
    Narrator(out).say("Sandbox", "runs x")
    assert "Sandbox" in out.getvalue() and "runs x" in out.getvalue()
    assert capsys.readouterr().out == ""


def test_cache_clear_says_how_many_it_removed(monkeypatch, tmp_path, capsys):
    from doubleagent.cli import main
    from doubleagent.install import cache

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    (tmp_path / "doubleagent" / "verdicts" / "npm" / "x").mkdir(parents=True)
    (tmp_path / "doubleagent" / "verdicts" / "npm" / "x" / "1.json").write_text("{}")
    main(["cache", "clear"])
    assert capsys.readouterr().out == "Removed 1 saved verdict.\n"
    assert cache.clear(cache.home()) == 0


class _FakeRealSandbox:
    def __init__(self, picked):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def _stub_judging(monkeypatch, work):
    from doubleagent import check

    monkeypatch.setattr(check, "RealSandbox", _FakeRealSandbox)
    monkeypatch.setattr(check.harness, "run", work)


def test_judge_prints_the_verdicts_to_the_given_stream(monkeypatch, capsys):
    from io import StringIO

    from doubleagent import check

    async def work(*args, **kwargs):
        return [_attempt()]

    _stub_judging(monkeypatch, work)
    out = StringIO()
    sample = _sample("npm/ppt-creator-1.0.0")
    attempts = check.judge([sample, sample], "specialists", 0.5, False, out)
    assert len(attempts) == 1
    assert out.getvalue().startswith("Judging ppt-creator with specialists.")
    assert out.getvalue().count("ppt-creator 1.0.0 (npm)") == 1
    assert capsys.readouterr().out == ""


def test_check_temp_folder_is_in_the_scratch_dir(monkeypatch, tmp_path):
    from io import StringIO

    from doubleagent import check

    scratch = tmp_path / "shared" / "tmp"
    scratch.mkdir(parents=True)
    monkeypatch.setattr(check, "scratch_dir", lambda: scratch)
    seen = []

    async def work(*args, **kwargs):
        seen.append(kwargs["runs_dir"])
        return [_attempt()]

    _stub_judging(monkeypatch, work)
    check.judge(
        [_sample("npm/ppt-creator-1.0.0")], "specialists", 0.5, True, StringIO()
    )
    assert seen[0].parent == scratch
    assert not seen[0].exists()


def test_the_budget_stop_line_comes_after_the_verdicts(monkeypatch):
    from io import StringIO

    from doubleagent import check
    from doubleagent.eval.harness import BudgetGuardStop

    async def work(*args, **kwargs):
        raise BudgetGuardStop("over", [_attempt()])

    _stub_judging(monkeypatch, work)
    out = StringIO()
    check.judge([_sample("npm/ppt-creator-1.0.0")], "specialists", 0.5, False, out)
    text = out.getvalue()
    assert text.index("ppt-creator 1.0.0 (npm)") < text.index("Stopped early")


def test_the_cli_turns_registry_failures_into_a_clean_error(monkeypatch, capsys):
    from doubleagent import check
    from doubleagent.cli import main
    from doubleagent.install import registry

    monkeypatch.setenv("PYTHONHASHSEED", "0")
    for error in (
        registry.NotFound("nope not found on npm"),
        registry.Unsupported("odd"),
    ):

        def fail(*_, error=error):
            raise error

        monkeypatch.setattr(check, "run", fail)
        with pytest.raises(SystemExit) as stop:
            main(["check", "npm:nope"])
        assert stop.value.code == 2
        assert str(error) in capsys.readouterr().err


def test_the_check_command_sets_the_hash_seed_itself(monkeypatch):
    """The hook tells people to run `doubleagent check ...`, so it must work as typed."""
    from doubleagent import cli

    class Restarted(Exception):
        pass

    def restart(program: str, args: list[str]) -> None:
        assert (program, args) == (sys.executable, sys.orig_argv)
        assert os.environ["PYTHONHASHSEED"] == "0"
        raise Restarted

    def dotenv_sets_it_too_late() -> None:
        os.environ["PYTHONHASHSEED"] = "0"

    monkeypatch.setenv("PYTHONHASHSEED", "1")
    monkeypatch.setattr(cli, "load_env_files", dotenv_sets_it_too_late)
    monkeypatch.setattr(os, "execv", restart)
    with pytest.raises(Restarted):
        cli.main(["check", "npm:axios"])
