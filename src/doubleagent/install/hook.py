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
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from doubleagent import check, runtime
from doubleagent.install import cache, commands, registry
from doubleagent.install.commands import Unchecked
from doubleagent.install.registry import PackageSpec
from doubleagent.sandbox import runner
from doubleagent.schemas import Attempt, Sample

BUDGET_S = 270
PODMAN_FIX = "podman machine start doubleagent"
MAX_EXPLANATION = 200
MAX_CLAIMS = 3


class PodmanUnavailable(Exception):
    """Podman does not answer; the message says how to fix it."""


class NoVerdict(Exception):
    """The agents gave no verdict for the package."""


def main() -> None:
    try:
        runtime.load_env_files()
        event = json.load(sys.stdin)
        result = decide(event, check_package)
    except json.JSONDecodeError:
        return
    except Exception as error:  # noqa: BLE001 - the hook must never crash
        print(f"doubleagent hook: {error}", file=sys.stderr)
        return
    if result is not None:
        print(json.dumps(result))


def decide(
    event: dict,
    check_package: Callable[[PackageSpec], cache.CachedVerdict],
    now: Callable[[], float] = time.monotonic,
    budget_s: float = BUDGET_S,
    has_terminal: Callable[[], bool] | None = None,
) -> dict | None:
    """The JSON to print for this tool call, or None to print nothing."""
    if event.get("tool_name") != "Bash":
        return None
    command = event.get("tool_input", {}).get("command", "")
    found = commands.targets(command)
    if not found:
        return None
    cwd = Path(event.get("cwd") or Path.cwd())
    problems: list[str] = []
    registry_reason = commands.custom_registry(command, cwd, os.environ)
    if registry_reason:
        problems.append(registry_reason)
    malicious: list[str] = []
    safe: list[str] = []
    start = now()
    for position, target in enumerate(found):
        if isinstance(target, Unchecked):
            problems.append(
                f"DoubleAgent could not check {target.text}: {target.reason}"
            )
            continue
        if now() - start > budget_s:
            unchecked = [
                _spec_text(t) for t in found[position:] if isinstance(t, PackageSpec)
            ]
            problems.append(
                f"DoubleAgent ran out of time before checking {', '.join(unchecked)}"
            )
            break
        try:
            verdict = check_package(target)
        except Exception as error:  # noqa: BLE001 - any failure is one package's error line
            problems.append(_error_line(target, error))
            continue
        if verdict.label == "Malicious":
            malicious.append(_malicious_line(verdict))
        else:
            safe.append(_safe_line(verdict))
    if has_terminal is None:
        has_terminal = _has_terminal
    attended = not unattended(event, has_terminal)
    return _combine(malicious, problems, safe, attended)


def unattended(event: dict, has_terminal: Callable[[], bool]) -> bool:
    """True when nobody can answer a permission prompt."""
    return event.get("permission_mode") == "bypassPermissions" or not has_terminal()


def _has_terminal() -> bool:
    try:
        open("/dev/tty").close()
    except OSError:
        return False
    return True


def _combine(
    malicious: list[str], problems: list[str], safe: list[str], attended: bool
) -> dict:
    if malicious:
        return _permission("ask" if attended else "deny", malicious + problems + safe)
    if problems and attended:
        return _permission("ask", problems + safe)
    if problems:
        return {"systemMessage": "\n".join(problems + safe)}
    return {"systemMessage": "\n".join(safe)}


def _permission(decision: str, lines: list[str]) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": "\n".join(lines),
        }
    }


def _spec_text(spec: PackageSpec) -> str:
    if spec.version is None:
        return spec.name
    separator = "@" if spec.ecosystem == "npm" else "=="
    return f"{spec.name}{separator}{spec.version}"


def _safe_line(verdict: cache.CachedVerdict) -> str:
    return (
        f"DoubleAgent: {verdict.name} {verdict.version} looks safe "
        "(checked in a sandbox; not a guarantee)"
    )


def _malicious_line(verdict: cache.CachedVerdict) -> str:
    separator = "@" if verdict.ecosystem == "npm" else "=="
    claims = "; ".join(verdict.claims[:MAX_CLAIMS])
    return (
        f"DoubleAgent found {verdict.name} {verdict.version} Malicious: "
        f"{verdict.explanation[:MAX_EXPLANATION]} Evidence: {claims}. "
        f"Reproduce: doubleagent check "
        f"{verdict.ecosystem}:{verdict.name}{separator}{verdict.version}"
    )


def _error_line(spec: PackageSpec, error: Exception) -> str:
    if isinstance(error, registry.NotFound):
        return f"DoubleAgent: {spec.name} was not found on npm/PyPI"
    if isinstance(error, registry.Unsupported | PodmanUnavailable):
        return f"DoubleAgent: {error}"
    return f"DoubleAgent could not check {spec.name}: {error}"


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
    [attempt] = check.judge(
        [sample], "specialists", budget=0.5, fresh=False, out=sys.stderr
    )
    verdict = _to_cached(sample, attempt)
    cache.save(verdict, cache.home())
    return verdict


@functools.cache
def _podman_problem() -> str | None:
    """Why podman is not usable, or None. Asked once per process."""
    try:
        subprocess.run(["podman", "info"], capture_output=True, timeout=10, check=True)
    except OSError, subprocess.SubprocessError:
        return f"podman is not running. Start it with: {PODMAN_FIX}"
    return None


def _to_cached(sample: Sample, attempt: Attempt) -> cache.CachedVerdict:
    if attempt.label_final is None:
        raise NoVerdict(attempt.error or "the agents gave no verdict")
    verdict = attempt.verdict
    return cache.CachedVerdict(
        ecosystem=sample.ecosystem,
        name=sample.name,
        version=sample.version,
        sha256=sample.sha256,
        file=Path(sample.artifact).name,
        label=attempt.label_final,
        explanation=verdict.explanation if verdict else ", ".join(attempt.rules_fired),
        claims=[finding.claim for finding in verdict.findings] if verdict else [],
        checked_at=datetime.now(UTC).isoformat(),
    )
