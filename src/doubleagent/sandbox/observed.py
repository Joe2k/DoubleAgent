"""Run the fixed, silent milestone-one fixture in local rootless Podman."""

import argparse
import hashlib
import re
import subprocess
import uuid
from pathlib import Path
from tempfile import mkdtemp
from time import monotonic

from doubleagent.schemas import BehaviorReport, PhaseResult, RunParams, Sample

IMAGE = "localhost/doubleagent-observed"
FIXTURE = Path(__file__).with_name("write_fixture.py")
# strace -y labels file descriptors. Limit this parser to ordinary absolute paths.
WRITE = re.compile(r"^write\(\d+<(/[^<>\\]+)>, .*\)\s+= ([1-9]\d*)$")


def files_written(trace: str) -> list[str]:
    paths = set()
    for line in trace.splitlines():
        if match := WRITE.fullmatch(line):
            paths.add(match[1])
    return sorted(paths)


def require_rootless_podman() -> None:
    rootless = subprocess.check_output(
        ["podman", "info", "--format", "{{.Host.Security.Rootless}}"], text=True
    )
    if rootless.strip() != "true":
        raise RuntimeError("This fixture requires rootless Podman")


def run_fixture(output_dir: Path) -> tuple[BehaviorReport, Path]:
    from doubleagent.sandbox.podman import arch  # podman imports this module

    require_rootless_podman()
    source = FIXTURE.read_bytes()
    sample = Sample(
        id="pypi/write_fixture",
        ecosystem="pypi",
        name="write_fixture",
        version="1",
        label="Safe",
        dataset="own",
        artifact=FIXTURE.name,
        sha256=hashlib.sha256(source).hexdigest(),
        language="python",
    )
    params = RunParams(phases=("execute",))
    run_id = f"{sample.sha256[:12]}-{params.key()}"
    output_dir.mkdir(parents=True, exist_ok=True)
    attempt = Path(mkdtemp(prefix=f"{run_id}-", dir=output_dir))
    trace_path = attempt / "strace.log"
    name = f"doubleagent-{uuid.uuid4().hex}"
    command = [
        "podman",
        "run",
        "-i",
        "--name",
        name,
        "--pull=never",
        f"--arch={arch()}",
        "--network=none",
        "--http-proxy=false",
        "--read-only",
        "--read-only-tmpfs=false",
        "--tmpfs=/tmp:rw,size=1m,noexec,nosuid,nodev,mode=1777",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        "--memory=128m",
        "--memory-swap=128m",
        "--cpus=1",
        "--pids-limit=32",
        "--env=PYTHONHASHSEED=0",
        IMAGE,
    ]
    started = monotonic()
    try:
        with trace_path.open("wb") as trace_file:
            result = subprocess.run(
                command,
                check=False,
                input=source,
                stdout=subprocess.PIPE,
                stderr=trace_file,
                timeout=30,
            )
        seconds = monotonic() - started
    finally:
        subprocess.run(["podman", "rm", "-f", "--ignore", name], check=True, timeout=30)

    trace = trace_path.read_text(errors="replace")
    if f"+++ exited with {result.returncode} +++" not in trace.splitlines():
        raise RuntimeError(
            f"Missing traced exit status. Inspect {trace_path}\n{trace[-2048:]}"
        )
    report = BehaviorReport(
        run_id=run_id,
        sample_id=sample.id,
        params=params,
        phases={
            "execute": PhaseResult(
                exit_code=result.returncode, seconds=seconds, timed_out=False
            )
        },
        processes=[],
        sensitive_reads=[],
        files_written=files_written(trace),
        network=[],
        env_reads=[],
        canary_hits=[],
        stdout_tail=result.stdout[-2048:].decode(errors="backslashreplace"),
        truncated=False,
        trace_lines=len(trace.splitlines()),
    )
    (attempt / "report.json").write_text(report.model_dump_json(indent=2) + "\n")
    return report, trace_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("runs"))
    report, trace_path = run_fixture(parser.parse_args().output_dir)
    print(report.model_dump_json(indent=2))
    print(trace_path)
