"""Non-LLM baselines: rules-only (the sandbox's hard rules) and GuardDog (static scan).

GuardDog runs inside a `--network none` container, since samples are only ever unzipped
inside a container. Build its image once on the VM:

    podman build -t doubleagent-guarddog -f src/doubleagent/eval/guarddog.Containerfile .
"""

import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from doubleagent.schemas import BehaviorReport, Label, Sample

GUARDDOG_IMAGE = "doubleagent-guarddog"
GUARDDOG_TIMEOUT_SECONDS = 300
SAMPLES_DIR = Path("data/samples")
_IN_CONTAINER = "/in/artifact"
_ZIP_SUFFIXES = (".zip", ".whl")  # a wheel is a zip
# Hard rules that force Malicious. `canary_written_outside` is recorded but does not
# force: rules.py says a canary written to a file does not mean exfiltration.
FORCING_RULES = frozenset({"canary_exfil"})

# Unpack into tmpfs (DataDog zips are password-protected; other artifacts are tarballs,
# wheels or plain zips), then scan the unpacked tree. stdout carries only GuardDog's
# JSON. HOME is the tmpfs, so semgrep (which GuardDog runs) can write its cache.
_SCAN_SCRIPT = """set -eu
mkdir -p /tmp/pkg
case "$ARTIFACT" in
  *.zip) unzip -q ${ZIP_PASSWORD:+-P "$ZIP_PASSWORD"} "$ARTIFACT" -d /tmp/pkg ;;
  *) tar -xf "$ARTIFACT" -C /tmp/pkg ;;
esac
exec guarddog "$ECOSYSTEM" scan /tmp/pkg --output-format=json
"""


def forces_malicious(rules_fired: list[str]) -> bool:
    """Whether any of the fired rules forces Malicious (see FORCING_RULES)."""
    return any(rule in FORCING_RULES for rule in rules_fired)


def rules_only(
    report: BehaviorReport, fired_rules: Callable[[BehaviorReport], list[str]]
) -> Label:
    """Malicious when a forcing hard rule fires on the report, else Safe."""
    return "Malicious" if forces_malicious(fired_rules(report)) else "Safe"


def guarddog_ecosystem(sample: Sample) -> str:
    """GuardDog scans npm and PyPI packages; MCP servers and skills are scanned as the
    package type of their language."""
    if sample.ecosystem in ("npm", "pypi"):
        return sample.ecosystem
    return "npm" if sample.language == "js" else "pypi"


def guarddog_command(sample: Sample, artifact: Path) -> list[str]:
    """The hardened `podman run` that unpacks `artifact` and scans it, offline."""
    # The script needs only zip vs. tarball; tar detects the compression itself.
    is_zip = artifact.suffix in _ZIP_SUFFIXES
    in_container = _IN_CONTAINER + (".zip" if is_zip else ".tar")
    env = {
        "ARTIFACT": in_container,
        "ECOSYSTEM": guarddog_ecosystem(sample),
        "HOME": "/tmp",
    }
    if sample.zip_password:
        env["ZIP_PASSWORD"] = sample.zip_password
    return [
        "podman", "run", "--rm",
        "--network", "none",
        "--cap-drop", "all",
        "--security-opt", "no-new-privileges",
        "--read-only",
        "--tmpfs", "/tmp:rw,size=512m",
        "--pids-limit", "256", "--memory", "1g", "--cpus", "1",
        "-v", f"{artifact.resolve()}:{in_container}:ro",
        *(arg for key, value in env.items() for arg in ("-e", f"{key}={value}")),
        GUARDDOG_IMAGE,
        "sh", "-c", _SCAN_SCRIPT,
    ]  # fmt: skip


class GuarddogError(RuntimeError):
    """The GuardDog container failed or printed something that is not a result."""


def parse_guarddog(output: str) -> Label:
    """Label from `guarddog <eco> scan --output-format=json`: Malicious when any rule
    matched. Raises GuarddogError on output that is not a GuardDog result, and when
    a rule errored (a scan with errors may have missed something, so it is not Safe)."""
    try:
        result: Any = json.loads(output)
    except json.JSONDecodeError as e:
        raise GuarddogError(f"output is not JSON: {output[:200]!r}") from e
    issues = result.get("issues") if isinstance(result, dict) else None
    if not isinstance(issues, int):
        raise GuarddogError(f"output has no issue count: {output[:200]!r}")
    if errors := result.get("errors"):
        raise GuarddogError(f"scan had errors: {json.dumps(errors)[:300]}")
    return "Malicious" if issues > 0 else "Safe"


def _run_podman(command: list[str]) -> str:
    done = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=GUARDDOG_TIMEOUT_SECONDS,
        check=False,  # the exit code is reported with stderr below
    )
    if done.returncode != 0:
        raise GuarddogError(f"container exited {done.returncode}: {done.stderr[-500:]}")
    return done.stdout


def guarddog(
    sample: Sample,
    *,
    samples_dir: Path = SAMPLES_DIR,
    run_container: Callable[[list[str]], str] = _run_podman,
) -> Label:
    """GuardDog's label for `sample`, scanned in a network-less container."""
    artifact = samples_dir / sample.artifact
    if not artifact.is_file():
        raise FileNotFoundError(f"artifact not found: {artifact}")
    return parse_guarddog(run_container(guarddog_command(sample, artifact)))
