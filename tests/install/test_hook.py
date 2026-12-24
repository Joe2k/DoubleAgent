import io
import json
import subprocess
import threading

import pytest

from doubleagent.install import cache, hook, registry
from doubleagent.install.registry import PackageSpec
from doubleagent.schemas import Attempt, Finding, Sample, Verdict

ATTENDED = {"tool_name": "Bash", "permission_mode": "default"}


def _event(command: str, **extra) -> dict:
    return {**ATTENDED, "tool_input": {"command": command}, **extra}


def _verdict(name="axios", version="1.7.9", label="Safe", ecosystem="npm"):
    return cache.CachedVerdict(
        ecosystem=ecosystem,
        name=name,
        version=version,
        sha256="abc",
        file=f"{name}.tgz",
        label=label,
        explanation="Sends ~/.aws/credentials to a server.",
        claims=["reads credentials", "opens a socket", "posts the file", "a fourth"],
        checked_at="2026-01-01T00:00:00+00:00",
    )


def _decide(command, check_package, **kwargs):
    kwargs.setdefault("has_terminal", lambda: True)
    return hook.decide(_event(command), check_package, **kwargs)


def _reason(result: dict | None) -> str:
    assert result is not None
    return result["hookSpecificOutput"]["permissionDecisionReason"]


def _decision(result: dict | None) -> str:
    assert result is not None
    return result["hookSpecificOutput"]["permissionDecision"]


def _by_name(**labels):
    return lambda spec: _verdict(
        spec.name, "1.0.0", labels.get(spec.name, "Safe"), spec.ecosystem
    )


def test_safe_gives_no_decision_only_a_note():
    result = _decide("npm i axios", lambda spec: _verdict())
    assert result == {
        "systemMessage": "DoubleAgent: axios 1.7.9 looks safe "
        "(checked in a sandbox; not a guarantee)"
    }


def test_malicious_asks_with_claims():
    result = _decide("npm i evil", lambda spec: _verdict("evil", "2.0.0", "Malicious"))
    assert _decision(result) == "ask"
    reason = _reason(result)
    assert "evil 2.0.0 Malicious" in reason
    assert "reads credentials; opens a socket; posts the file." in reason
    assert "a fourth" not in reason
    assert "Reproduce: doubleagent check npm:evil@2.0.0" in reason


def test_malicious_pypi_reproduce_line_uses_pypi_syntax():
    check = lambda spec: _verdict("evil", "2.0.0", "Malicious", "pypi")
    assert "doubleagent check pypi:evil==2.0.0" in _reason(
        _decide("pip install evil", check)
    )


def test_malicious_explanation_is_cut():
    long = _verdict("evil", label="Malicious").model_copy(
        update={"explanation": "x" * 500}
    )
    assert "x" * 201 not in _reason(_decide("npm i evil", lambda spec: long))


def test_malicious_denies_when_unattended():
    event = _event("npm i evil", permission_mode="bypassPermissions")
    result = hook.decide(
        event,
        lambda spec: _verdict("evil", label="Malicious"),
        has_terminal=lambda: True,
    )
    assert _decision(result) == "deny"


def test_malicious_denies_without_a_terminal():
    result = _decide(
        "npm i evil",
        lambda spec: _verdict("evil", label="Malicious"),
        has_terminal=lambda: False,
    )
    assert _decision(result) == "deny"


def test_one_malicious_among_safe_ones_asks_and_lists_every_package():
    result = _decide("npm i axios evil lodash", _by_name(evil="Malicious"))
    assert _decision(result) == "ask"
    reason = _reason(result)
    assert "axios 1.0.0 looks safe" in reason
    assert "evil 1.0.0 Malicious" in reason
    assert "did not check lodash" in reason


def test_one_unchecked_among_safe_ones_asks():
    result = _decide("npm i axios ./local-dir", _by_name())
    assert _decision(result) == "ask"
    assert "could not check ./local-dir" in _reason(result)
    assert "axios 1.0.0 looks safe" in _reason(result)


def test_errors_ask_when_attended_and_pass_with_a_note_when_not():
    def broken(spec):
        raise RuntimeError("boom")

    asked = _decide("npm i axios", broken)
    assert _decision(asked) == "ask"
    assert "DoubleAgent could not check axios: boom" in _reason(asked)

    passed = _decide("npm i axios", broken, has_terminal=lambda: False)
    assert list(passed) == ["systemMessage"]
    assert "could not check axios: boom" in passed["systemMessage"]


def test_not_bash_or_no_install_prints_nothing():
    never = lambda spec: pytest.fail("must not check")
    assert hook.decide({"tool_name": "Read"}, never) is None
    assert _decide("ls -la", never) is None


def test_cached_verdicts_answer_without_judging(monkeypatch, tmp_path):
    monkeypatch.setattr(hook.registry, "fetch", lambda spec, samples: _sample())
    monkeypatch.setattr(hook.cache, "home", lambda: tmp_path)
    monkeypatch.setattr(hook.check, "judge", lambda *a, **k: pytest.fail("judged"))
    cache.save(_verdict(), tmp_path)
    assert hook.check_package(PackageSpec("npm", "axios", "1.7.9")) == _verdict()


def test_unknown_package_asks_not_found():
    def missing(spec):
        raise registry.NotFound("nope not found on npm")

    result = _decide("npm i nope", missing)
    assert _decision(result) == "ask"
    assert "DoubleAgent: nope not found on npm" in _reason(result)


def test_podman_down_asks_fast_with_the_fix():
    def down(spec):
        raise hook.PodmanUnavailable(f"podman is not running: {hook.PODMAN_FIX}")

    result = _decide("npm i axios", down)
    assert _decision(result) == "ask"
    assert "podman machine start doubleagent" in _reason(result)


def test_out_of_time_asks_for_the_rest():
    ticks = iter([0, 0, 1000])
    result = _decide(
        "npm i axios lodash", _by_name(), now=lambda: next(ticks), budget_s=270
    )
    assert _decision(result) == "ask"
    reason = _reason(result)
    assert "axios 1.0.0 looks safe" in reason
    assert "ran out of time before checking lodash" in reason


def test_custom_registry_asks(monkeypatch):
    monkeypatch.setattr(
        hook.commands, "custom_registry", lambda c, cwd, env: "uses a private registry"
    )
    result = _decide("npm i axios", _by_name())
    assert _decision(result) == "ask"
    assert "uses a private registry" in _reason(result)


def test_cwd_from_the_event_reaches_custom_registry(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(
        hook.commands, "custom_registry", lambda c, cwd, env: seen.append(cwd)
    )
    hook.decide(
        _event("npm i axios", cwd=str(tmp_path)), _by_name(), has_terminal=lambda: True
    )
    assert seen == [tmp_path]


def test_unattended_checks_the_mode_and_the_terminal():
    assert hook.unattended({"permission_mode": "bypassPermissions"}, lambda: True)
    assert hook.unattended({"permission_mode": "default"}, lambda: False)
    assert not hook.unattended({"permission_mode": "default"}, lambda: True)


# check_package


def _sample(sha256="abc") -> Sample:
    return Sample(
        id="npm/axios-1.7.9",
        ecosystem="npm",
        name="axios",
        version="1.7.9",
        label="Safe",
        dataset="own",
        artifact="registry/axios.tgz",
        sha256=sha256,
        language="js",
    )


def _attempt(
    label_final="Malicious",
    error=None,
    label_raw=None,
    rules_fired=(),
    agents="Malicious",
) -> Attempt:
    verdict = Verdict(
        label=agents,
        confidence=0.9,
        findings=[
            Finding(claim="reads credentials", quote="q", ref_kind="trace", ref="run:1")
        ],
        explanation="Steals secrets.",
    )
    return Attempt(
        sample_id="npm/axios-1.7.9",
        arm="specialists",
        repeat=0,
        label_true="Safe",
        label_raw=label_raw or label_final,
        label_final=label_final,
        outcome="correct",
        verdict=verdict if label_final else None,
        rules_fired=list(rules_fired),
        requests=1,
        input_tokens=1,
        output_tokens=1,
        cost_usd=0.1,
        seconds=1,
        followup_runs=0,
        findings_total=1,
        findings_valid=1,
        llm_log_file=None,
        error=error,
    )


@pytest.fixture
def judged(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(hook.registry, "fetch", lambda spec, samples: _sample())
    monkeypatch.setattr(hook.cache, "home", lambda: tmp_path)
    monkeypatch.setattr(hook, "_podman_problem", lambda: None)

    def judge(samples, arm, budget, fresh, out):
        calls.append((arm, budget, fresh))
        return [_attempt()]

    monkeypatch.setattr(hook.check, "judge", judge)
    return calls


SPEC = PackageSpec("npm", "axios", "1.7.9")


def test_a_miss_is_judged_saved_and_then_answered_from_the_cache(judged, tmp_path):
    first = hook.check_package(SPEC)
    assert (first.label, first.claims, first.sha256) == (
        "Malicious",
        ["reads credentials"],
        "abc",
    )
    assert hook.check_package(SPEC) == first
    assert judged == [("specialists", 0.5, True)]


def test_a_changed_artifact_is_judged_again(judged, tmp_path):
    cache.save(_verdict().model_copy(update={"sha256": "old"}), tmp_path)
    hook.check_package(SPEC)
    assert len(judged) == 1


def test_an_attempt_without_a_verdict_raises_its_error(judged, monkeypatch):
    monkeypatch.setattr(
        hook.check, "judge", lambda *a, **k: [_attempt(None, error="budget gone")]
    )
    with pytest.raises(hook.NoVerdict, match="budget gone"):
        hook.check_package(SPEC)


def test_podman_down_raises_with_the_fix(judged, monkeypatch):
    monkeypatch.setattr(hook, "_podman_problem", lambda: "podman is down")
    with pytest.raises(hook.PodmanUnavailable, match="podman is down"):
        hook.check_package(SPEC)
    assert judged == []


@pytest.fixture
def fresh_preflight(monkeypatch):
    monkeypatch.setenv("CONTAINER_CONNECTION", "doubleagent")
    hook._podman_problem.cache_clear()
    yield
    hook._podman_problem.cache_clear()


def test_the_podman_preflight_runs_at_most_once(fresh_preflight, monkeypatch):
    runs = []
    monkeypatch.setattr(hook.subprocess, "run", lambda *a, **k: runs.append(a))
    assert hook._podman_problem() is None
    assert hook._podman_problem() is None
    assert len(runs) == 1


def test_a_failed_preflight_names_the_fix(fresh_preflight, monkeypatch):
    def fail(*args, **kwargs):
        raise hook.subprocess.TimeoutExpired("podman", 10)

    monkeypatch.setattr(hook.subprocess, "run", fail)
    assert "podman machine start doubleagent" in (hook._podman_problem() or "")


# main


def _prepare_main(monkeypatch, stdin: str) -> None:
    monkeypatch.setattr(hook.runtime, "load_env_files", lambda: None)
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))


def _run_main(monkeypatch, capfd, stdin: str):
    """main moves fd 1 and sys.stdout for good; capfd puts both back after the test."""
    _prepare_main(monkeypatch, stdin)
    hook.main()
    return capfd.readouterr()


def test_main_prints_nothing_for_malformed_input(monkeypatch, capfd):
    assert _run_main(monkeypatch, capfd, "not json").out == ""


def test_main_prints_nothing_for_a_non_bash_event(monkeypatch, capfd):
    out = _run_main(monkeypatch, capfd, json.dumps({"tool_name": "Read"})).out
    assert out == ""


def test_main_prints_the_decision_json(monkeypatch, capfd):
    monkeypatch.setattr(hook, "check_package", lambda spec: _verdict())
    event = json.dumps(_event("npm i axios"))
    out = _run_main(monkeypatch, capfd, event).out
    assert "systemMessage" in json.loads(out)


def test_main_survives_an_unexpected_error(monkeypatch, capfd):
    def explode(event, check_package):
        raise RuntimeError("bug")

    monkeypatch.setattr(hook, "decide", explode)
    captured = _run_main(monkeypatch, capfd, json.dumps(_event("npm i axios")))
    assert captured.out == ""
    assert "bug" in captured.err


# fixes


def test_a_hard_rule_replaces_the_agents_benign_explanation(judged, monkeypatch):
    attempt = _attempt(
        "Malicious", label_raw="Safe", rules_fired=["canary_exfil"], agents="Safe"
    )
    monkeypatch.setattr(hook.check, "judge", lambda *a, **k: [attempt])
    verdict = hook.check_package(SPEC)
    assert verdict.label == "Malicious"
    assert verdict.explanation.startswith(
        "A hard rule fired: canary_exfil (a planted fake secret reached the fake internet)."
    )
    assert verdict.claims == []


def test_agreeing_agents_keep_their_own_explanation(judged, monkeypatch):
    attempt = _attempt("Malicious", rules_fired=["canary_exfil"])
    monkeypatch.setattr(hook.check, "judge", lambda *a, **k: [attempt])
    verdict = hook.check_package(SPEC)
    assert verdict.explanation == "Steals secrets."
    assert verdict.claims == ["reads credentials"]


def test_no_attempt_raises_a_readable_error(judged, monkeypatch):
    monkeypatch.setattr(hook.check, "judge", lambda *a, **k: [])
    with pytest.raises(hook.NoVerdict, match="no verdict"):
        hook.check_package(SPEC)


def test_out_of_time_names_every_remaining_target_including_unchecked():
    ticks = iter([0, 0, 1000])
    result = _decide(
        "npm i axios lodash ./local-dir", _by_name(), now=lambda: next(ticks)
    )
    reason = _reason(result)
    assert "ran out of time before checking lodash, ./local-dir" in reason


def test_an_error_shows_only_a_short_first_line():
    def long(spec):
        raise RuntimeError("first line\nsecond line " + "x" * 500)

    line = _reason(_decide("npm i axios", long))
    assert "second line" not in line
    assert len(line) < 250


def test_an_error_without_a_message_shows_its_type():
    def silent(spec):
        raise KeyError()

    assert "could not check axios: KeyError" in _reason(_decide("npm i axios", silent))


def test_unsupported_shows_its_message():
    def unsupported(spec):
        raise registry.Unsupported("axios has no Linux build")

    assert "axios has no Linux build" in _reason(_decide("npm i axios", unsupported))


def test_unattended_unchecked_target_gives_only_a_note():
    result = _decide("npm i axios ./local-dir", _by_name(), has_terminal=lambda: False)
    assert list(result) == ["systemMessage"]
    assert "could not check ./local-dir" in result["systemMessage"]


def test_unattended_custom_registry_gives_only_a_note(monkeypatch):
    monkeypatch.setattr(
        hook.commands, "custom_registry", lambda c, cwd, env: "uses a private registry"
    )
    result = _decide("npm i axios", _by_name(), has_terminal=lambda: False)
    assert list(result) == ["systemMessage"]
    assert "uses a private registry" in result["systemMessage"]


def test_main_keeps_stray_prints_and_child_output_out_of_the_json(monkeypatch, capfd):
    def chatty(event, check_package):
        print("stray")
        subprocess.run(["echo", "noise"], check=True)
        return {"systemMessage": "ok"}

    monkeypatch.setattr(hook, "decide", chatty)
    captured = _run_main(monkeypatch, capfd, json.dumps(_event("npm i axios")))
    assert captured.out == '{"systemMessage": "ok"}\n'
    assert "stray" in captured.err
    assert "noise" in captured.err


def test_no_verdict_and_no_rule_gets_a_plain_explanation(judged, monkeypatch):
    attempt = _attempt("Malicious").model_copy(update={"verdict": None})
    monkeypatch.setattr(hook.check, "judge", lambda *a, **k: [attempt])
    assert hook.check_package(SPEC).explanation == "No explanation was given."


# final review fixes


def test_the_preflight_refuses_any_podman_but_our_own_vm(fresh_preflight, monkeypatch):
    monkeypatch.setattr(hook.subprocess, "run", lambda *a, **k: pytest.fail("ran"))
    for connection in ("", "podman-machine-default"):
        monkeypatch.setenv("CONTAINER_CONNECTION", connection)
        hook._podman_problem.cache_clear()
        problem = hook._podman_problem() or ""
        assert "DoubleAgent only checks packages in its own VM" in problem
        assert "doubleagent setup" in problem
    monkeypatch.delenv("CONTAINER_CONNECTION")
    hook._podman_problem.cache_clear()
    assert "its own VM" in (hook._podman_problem() or "")


def test_the_preflight_accepts_our_own_vm(fresh_preflight, monkeypatch):
    monkeypatch.setattr(hook.subprocess, "run", lambda *a, **k: None)
    assert hook._podman_problem() is None


def test_a_missing_podman_binary_says_to_install_it(fresh_preflight, monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("podman")

    monkeypatch.setattr(hook.subprocess, "run", missing)
    problem = hook._podman_problem() or ""
    assert "podman is not installed or not on PATH" in problem
    assert "not running" not in problem


def test_each_malicious_claim_is_cut():
    long = _verdict("evil", label="Malicious").model_copy(
        update={"claims": ["y" * 500]}
    )
    reason = _reason(_decide("npm i evil", lambda spec: long))
    assert "y" * 119 + "…" in reason
    assert "y" * 120 not in reason


def test_not_found_uses_the_registry_text_for_a_removed_version():
    def missing(spec):
        raise registry.NotFound("axios@9.9.9 not found on npm")

    assert "DoubleAgent: axios@9.9.9 not found on npm" in _reason(
        _decide("npm i axios@9.9.9", missing)
    )


def test_a_requirements_file_gives_a_note_not_a_question():
    never = lambda spec: pytest.fail("must not check")
    for command in ("pip install -r req.txt", "pip install -c cons.txt"):
        result = _decide(command, never)
        assert list(result) == ["systemMessage"]
    note = _decide("pip install -r req.txt", never)["systemMessage"]
    assert note == (
        "DoubleAgent did not check -r req.txt: "
        "packages in a requirements file are not checked"
    )


def test_an_editable_install_still_asks():
    assert _decision(_decide("pip install -e .", _by_name())) == "ask"


def test_on_malicious_deny_denies_even_when_attended(monkeypatch):
    monkeypatch.setenv("DOUBLEAGENT_ON_MALICIOUS", "deny")
    result = _decide("npm i evil", lambda spec: _verdict("evil", label="Malicious"))
    assert _decision(result) == "deny"


def test_on_malicious_defaults_to_ask(monkeypatch):
    monkeypatch.delenv("DOUBLEAGENT_ON_MALICIOUS", raising=False)
    result = _decide("npm i evil", lambda spec: _verdict("evil", label="Malicious"))
    assert _decision(result) == "ask"


@pytest.fixture
def stuck():
    """A check that never ends until the test is over; its worker thread is a daemon."""
    release = threading.Event()

    def check(spec):
        if spec.name == "slow":
            release.wait()
        return _verdict(spec.name, "1.0.0", "Safe", spec.ecosystem)

    yield check
    release.set()


def test_a_slow_check_runs_out_of_time_and_names_the_rest(stuck):
    result = _decide("npm i axios slow lodash ./local", stuck, budget_s=0.05)
    assert _decision(result) == "ask"
    reason = _reason(result)
    assert "axios 1.0.0 looks safe" in reason
    assert "DoubleAgent ran out of time checking slow" in reason
    assert "ran out of time before checking lodash, ./local" in reason


def test_a_slow_check_is_only_a_note_when_unattended(stuck):
    result = _decide("npm i slow", stuck, budget_s=0.05, has_terminal=lambda: False)
    assert list(result) == ["systemMessage"]
    assert "ran out of time checking slow" in result["systemMessage"]


def test_a_malicious_found_before_time_ran_out_still_asks():
    ticks = iter([0, 0, 1000])
    result = _decide(
        "npm i evil axios", _by_name(evil="Malicious"), now=lambda: next(ticks)
    )
    assert _decision(result) == "ask"
    assert "evil 1.0.0 Malicious" in _reason(result)
    assert "ran out of time before checking axios" in _reason(result)


def test_no_check_starts_after_a_malicious_verdict():
    checked = []

    def check(spec):
        checked.append(spec.name)
        return _verdict(
            spec.name, "1.0.0", "Malicious" if spec.name == "evil" else "Safe"
        )

    result = _decide("npm i axios evil lodash ./local", check)
    assert checked == ["axios", "evil"]
    reason = _reason(result)
    assert (
        "DoubleAgent did not check lodash: it stops at the first Malicious package"
        in reason
    )
    assert "could not check ./local" in reason


def test_a_print_after_the_decision_cannot_reach_stdout(monkeypatch, capfd):
    """A timed-out check keeps running in its thread after main has answered."""
    answered = threading.Event()
    lingering = []

    def decide_and_linger(event, check_package):
        def late() -> None:
            answered.wait()
            print("late")
            subprocess.run(["echo", "late child"], check=True)

        lingering.append(threading.Thread(target=late, daemon=True))
        lingering[0].start()
        return {"systemMessage": "ok"}

    monkeypatch.setattr(hook, "decide", decide_and_linger)
    _prepare_main(monkeypatch, json.dumps(_event("npm i axios")))
    hook.main()
    answered.set()
    lingering[0].join()
    captured = capfd.readouterr()
    assert captured.out == '{"systemMessage": "ok"}\n'
    assert "late" in captured.err and "late child" in captured.err


def test_unchecked_targets_start_no_worker_thread(monkeypatch):
    monkeypatch.setattr(hook.threading, "Thread", lambda *a, **k: pytest.fail("thread"))
    result = _decide("npm i ./local", lambda spec: pytest.fail("checked"))
    assert "could not check ./local" in _reason(result)


def test_shorten_cuts_at_a_space_and_marks_the_cut():
    text = "alpha beta gamma delta"
    assert hook._shorten(text, 13) == "alpha beta…"
    assert hook._shorten(text, len(text)) == text
    assert hook._shorten("short", 100) == "short"


def test_malicious_line_cuts_long_text_at_words():
    verdict = _verdict("evil", label="Malicious").model_copy(
        update={"explanation": "word " * 100, "claims": ["claim " * 50]}
    )
    reason = hook._malicious_line(verdict)
    explanation, rest = reason.split("Malicious: ")[1].split(" Evidence: ")
    claim = rest.split(" Reproduce:")[0]
    assert explanation.endswith("word…")
    assert claim.endswith("claim…")


def test_malicious_line_has_no_double_period():
    verdict = _verdict("evil", label="Malicious").model_copy(
        update={"explanation": "Bad.", "claims": ["It steals."]}
    )
    line = hook._malicious_line(verdict)
    assert ".." not in line
    assert "Malicious: Bad. Evidence: It steals. Reproduce:" in line


def test_malicious_line_for_a_real_verdict_reads_cleanly():
    verdict = _verdict("ppt-creator", "1.0.0", "Malicious").model_copy(
        update={
            "explanation": "The package has no PowerPoint functionality; instead its index.js gathers host fingerprinting data (install path, home directory, hostname, username, DNS servers, package.json) plus the contents of /etc/passwd and /etc/hosts, prints it to stdout, and POSTs it over HTTPS to a hard-coded domain.",
            "claims": [
                "The package defines a preinstall hook that runs index.js automatically on install, so the payload executes with no user action.",
                "index.js builds a tracking blob collecting host identity and system files: package path, home directory, hostname, username, DNS servers and package.json.",
                "It reads /etc/passwd and /etc/hosts from the victim machine to include in the exfiltrated payload.",
            ],
        }
    )
    line = hook._malicious_line(verdict)
    assert ".." not in line
    assert "with no user ;" not in line and "usern;" not in line
    for piece in line.split(" Evidence: ")[1].split(". Reproduce:")[0].split("; "):
        assert piece.endswith(("…", "action", "package.json", "payload"))
    assert line.endswith("Reproduce: doubleagent check npm:ppt-creator@1.0.0")


def test_malicious_line_has_no_period_after_a_cut_claim():
    verdict = _verdict("evil", label="Malicious").model_copy(
        update={"claims": ["short claim", "claim " * 50]}
    )
    line = hook._malicious_line(verdict)
    assert "…." not in line
    assert "… Reproduce:" in line
