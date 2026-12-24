"""The Claude Code PreToolUse hook: check the packages a Bash command installs.

stdout carries only the decision JSON (or nothing); narration goes to stderr.
Exit status is always 0: a crash would only make Claude Code ask the user as usual,
but we would lose our message.
"""

import functools
import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, wait
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from doubleagent import check, runtime
from doubleagent.install import cache, commands, registry, setup
from doubleagent.install.commands import Unchecked
from doubleagent.install.registry import PackageSpec
from doubleagent.sandbox import runner
from doubleagent.schemas import Attempt, Sample

BUDGET_S = 270
PODMAN_FIX = "podman machine start doubleagent"
NOT_OUR_VM = "DoubleAgent only checks packages in its own VM. Run `doubleagent setup`."
NO_PODMAN = (
    "podman is not installed or not on PATH — install it, then run `doubleagent setup`"
)
MAX_EXPLANATION = 200
MAX_CLAIMS = 3
MAX_CLAIM = 120
MAX_ERROR = 160
ELLIPSIS = "…"
RULE_MEANINGS = {
    "canary_exfil": "a planted fake secret reached the fake internet",
}


@dataclass(frozen=True)
class PackageResult:
    severity: Literal["malicious", "problem", "safe"]
    line: str


class PodmanUnavailable(Exception):
    """Podman does not answer; the message says how to fix it."""


class NoVerdict(Exception):
    """The agents gave no verdict for the package."""


class OutOfTime(Exception):
    """A package check did not finish within the hook's time budget."""


def main() -> None:
    # Only our JSON may reach stdout. Everything else goes to stderr for the rest of
    # the process: prints, child processes, and a timed-out check still running.
    sys.stdout.flush()
    json_out = os.fdopen(os.dup(1), "w")
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    with json_out:
        result = _decide_from_stdin()
        if result is not None:
            json_out.write(json.dumps(result) + "\n")


def _decide_from_stdin() -> dict | None:
    try:
        runtime.load_env_files()
        return decide(json.load(sys.stdin), check_package)
    except json.JSONDecodeError:
        return None
    except Exception as error:  # noqa: BLE001 - the hook must never crash
        print(f"doubleagent hook: {error}", file=sys.stderr)
        return None


def _has_terminal() -> bool:
    try:
        open("/dev/tty").close()
    except OSError:
        return False
    return True


def decide(
    event: dict,
    check_package: Callable[[PackageSpec], cache.CachedVerdict],
    now: Callable[[], float] = time.monotonic,
    budget_s: float = BUDGET_S,
    has_terminal: Callable[[], bool] = _has_terminal,
) -> dict | None:
    """The JSON to print for this tool call, or None to print nothing."""
    if event.get("tool_name") != "Bash":
        return None
    command = commands.read(event.get("tool_input", {}).get("command", ""))
    if not command.targets:
        return None
    cwd = Path(event.get("cwd") or Path.cwd())
    registry_reason = commands.custom_registry(command, cwd, os.environ)
    results = _check_all(command.targets, check_package, now, budget_s)
    attended = not unattended(event, has_terminal)
    always_deny = os.environ.get("DOUBLEAGENT_ON_MALICIOUS") == "deny"
    on_malicious = "ask" if attended and not always_deny else "deny"
    return _combine(results, registry_reason, attended, on_malicious)


def _check_all(
    found: list[PackageSpec | Unchecked],
    check_package: Callable[[PackageSpec], cache.CachedVerdict],
    now: Callable[[], float],
    budget_s: float,
) -> list[PackageResult]:
    """One result per target, in order. Checks stop when time runs out or at a Malicious one."""
    deadline = now() + budget_s
    results: list[PackageResult] = []
    for position, target in enumerate(found):
        seconds_left = deadline - now()
        if seconds_left <= 0:
            results.append(_out_of_time_before(found[position:]))
            break
        if isinstance(target, Unchecked):
            results.append(_unchecked_result(target))
            continue
        if _has_malicious(results):
            results.append(_stopped_at_malicious(target))
            continue
        work = functools.partial(_check_one, target, check_package)
        try:
            results.append(_call_with_deadline(work, seconds_left))
        except OutOfTime:
            line = f"DoubleAgent ran out of time checking {_target_text(target)}"
            results.append(PackageResult("problem", line))
            if found[position + 1 :]:
                results.append(_out_of_time_before(found[position + 1 :]))
            break
    return results


def _has_malicious(results: list[PackageResult]) -> bool:
    return any(result.severity == "malicious" for result in results)


def _stopped_at_malicious(spec: PackageSpec) -> PackageResult:
    return PackageResult(
        "problem",
        f"DoubleAgent did not check {spec.name}: it stops at the first Malicious package",
    )


def _out_of_time_before(targets: list[PackageSpec | Unchecked]) -> PackageResult:
    names = ", ".join(_target_text(target) for target in targets)
    return PackageResult(
        "problem", f"DoubleAgent ran out of time before checking {names}"
    )


def _check_one(
    spec: PackageSpec, check_package: Callable[[PackageSpec], cache.CachedVerdict]
) -> PackageResult:
    try:
        verdict = check_package(spec)
    except Exception as error:  # noqa: BLE001 - any failure is one package's error line
        return PackageResult("problem", _error_line(spec, error))
    if verdict.label == "Malicious":
        return PackageResult("malicious", _malicious_line(verdict))
    return PackageResult("safe", _safe_line(verdict))


def _unchecked_result(target: Unchecked) -> PackageResult:
    if target.reason in commands.PACKAGE_LIST_FILES:
        line = (
            f"DoubleAgent did not check {target.text}: "
            f"packages in {target.reason} are not checked"
        )
        return PackageResult("safe", line)
    line = f"DoubleAgent could not check {target.text}: {target.reason}"
    return PackageResult("problem", line)


def _call_with_deadline[T](work: Callable[[], T], seconds: float) -> T:
    """work()'s result, or OutOfTime after `seconds`.

    The work runs in a daemon thread, so one that is still running cannot keep
    the hook from exiting.
    """
    future: Future[T] = Future()
    threading.Thread(target=_settle, args=(future, work), daemon=True).start()
    done, _ = wait([future], timeout=seconds)
    if not done:
        raise OutOfTime
    return future.result()


def _settle[T](future: Future[T], work: Callable[[], T]) -> None:
    try:
        future.set_result(work())
    except Exception as error:  # noqa: BLE001 - handed to the waiting thread
        future.set_exception(error)


def unattended(event: dict, has_terminal: Callable[[], bool]) -> bool:
    """True when nobody can answer a permission prompt."""
    return event.get("permission_mode") == "bypassPermissions" or not has_terminal()


def _combine(
    results: list[PackageResult],
    registry_reason: str | None,
    attended: bool,
    on_malicious: str,
) -> dict:
    lines = {
        severity: [r.line for r in results if r.severity == severity]
        for severity in ("malicious", "problem", "safe")
    }
    if registry_reason:
        lines["problem"].insert(0, registry_reason)
    everything = lines["malicious"] + lines["problem"] + lines["safe"]
    if lines["malicious"]:
        return _permission(on_malicious, everything)
    if lines["problem"] and attended:
        return _permission("ask", everything)
    return {"systemMessage": "\n".join(everything)}


def _permission(decision: str, lines: list[str]) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": "\n".join(lines),
        }
    }


def _target_text(target: PackageSpec | Unchecked) -> str:
    if isinstance(target, Unchecked):
        return target.text
    if target.version is None:
        return target.name
    return _spec_text(target.ecosystem, target.name, target.version)


def _spec_text(ecosystem: str, name: str, version: str) -> str:
    separator = "@" if ecosystem == "npm" else "=="
    return f"{ecosystem}:{name}{separator}{version}"


def _safe_line(verdict: cache.CachedVerdict) -> str:
    return (
        f"DoubleAgent: {verdict.name} {verdict.version} looks safe "
        "(checked in a sandbox; not a guarantee)"
    )


def _malicious_line(verdict: cache.CachedVerdict) -> str:
    explanation = _sentence(_shorten(verdict.explanation.rstrip("."), MAX_EXPLANATION))
    claims = "; ".join(
        _shorten(claim.rstrip("."), MAX_CLAIM) for claim in verdict.claims[:MAX_CLAIMS]
    )
    claims = _sentence(claims)
    return (
        f"DoubleAgent found {verdict.name} {verdict.version} Malicious: "
        f"{explanation} Evidence: {claims} "
        f"Reproduce: doubleagent check "
        f"{_spec_text(verdict.ecosystem, verdict.name, verdict.version)}"
    )


def _sentence(text: str) -> str:
    """End with a period, unless the text already ends with an ellipsis."""
    return text if text.endswith(ELLIPSIS) else text + "."


def _shorten(text: str, limit: int) -> str:
    """At most `limit` characters, cut at a space, with an ellipsis if cut."""
    if len(text) <= limit:
        return text
    room = limit - len(ELLIPSIS)
    cut = text[:room]
    if text[room] != " " and " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:") + ELLIPSIS


def _error_line(spec: PackageSpec, error: Exception) -> str:
    # These say which package, registry or setup step, and what to do.
    if isinstance(error, registry.NotFound | registry.Unsupported | PodmanUnavailable):
        return f"DoubleAgent: {error}"
    return f"DoubleAgent could not check {spec.name}: {_short(error)}"


def _short(error: Exception) -> str:
    lines = str(error).splitlines()
    first_line = lines[0] if lines else ""
    return (first_line or type(error).__name__)[:MAX_ERROR]


def check_package(spec: PackageSpec) -> cache.CachedVerdict:
    """The saved verdict for this exact artifact, or a new one from the sandbox."""
    sample = registry.fetch(spec, runner.SAMPLES)
    saved = cache.lookup(
        sample.ecosystem, sample.name, sample.version, sample.sha256, cache.home()
    )
    if saved:
        return saved
    problem = _podman_problem()
    if problem:
        raise PodmanUnavailable(problem)
    attempts = check.judge(
        [sample], "specialists", budget=0.5, fresh=True, out=sys.stderr
    )
    if not attempts:
        raise NoVerdict("the agents gave no verdict (the budget guard stopped first)")
    verdict = _to_cached(sample, attempts[0])
    cache.save(verdict, cache.home())
    return verdict


@functools.cache
def _podman_problem() -> str | None:
    """Why podman is not usable, or None. Asked once per process."""
    # Without our VM, podman would run the package on this machine itself.
    if os.environ.get("CONTAINER_CONNECTION") != setup.MACHINE:
        return NOT_OUR_VM
    try:
        subprocess.run(["podman", "info"], capture_output=True, timeout=10, check=True)
    except FileNotFoundError:
        return NO_PODMAN
    except OSError, subprocess.SubprocessError:
        return f"podman is not running. Start it with: {PODMAN_FIX}"
    return None


def _to_cached(sample: Sample, attempt: Attempt) -> cache.CachedVerdict:
    if attempt.label_final is None:
        raise NoVerdict(attempt.error or "the agents gave no verdict")
    explanation, claims = _explain(attempt)
    return cache.CachedVerdict(
        ecosystem=sample.ecosystem,
        name=sample.name,
        version=sample.version,
        sha256=sample.sha256,
        file=Path(sample.artifact).name,
        label=attempt.label_final,
        explanation=explanation,
        claims=claims,
        checked_at=datetime.now(UTC).isoformat(),
    )


def _explain(attempt: Attempt) -> tuple[str, list[str]]:
    """The agents' words, unless a hard rule overrode their label: then the rules speak."""
    verdict = attempt.verdict
    if verdict is not None:
        overruled = bool(attempt.rules_fired) and verdict.label != attempt.label_final
        if not overruled:
            return verdict.explanation, [finding.claim for finding in verdict.findings]
    if not attempt.rules_fired:
        return "No explanation was given.", []
    rules = ", ".join(
        f"{rule} ({RULE_MEANINGS[rule]})" if rule in RULE_MEANINGS else rule
        for rule in attempt.rules_fired
    )
    return f"A hard rule fired: {rules}.", []
