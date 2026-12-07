"""Fixed, bounded probes exercise phase isolation, follow-ups and cache reuse."""

import hashlib
import json
import platform
import zipfile

import pytest

from doubleagent.sandbox import report, runner
from doubleagent.schemas import RunParams, Sample

pytestmark = [
    pytest.mark.podman,
    pytest.mark.skipif(
        platform.system() != "Linux" or platform.machine() != "aarch64",
        reason="arm64 Lima",
    ),
]


def probe(tmp_path, monkeypatch, script):
    monkeypatch.setattr(runner, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(runner, "SAMPLES", tmp_path)
    archive = tmp_path / "probe.zip"
    with zipfile.ZipFile(archive, "w") as target:
        target.writestr("scripts/check.py", script)
    return Sample(
        id="skill/probe",
        name="probe",
        dataset="own",
        version="1",
        label="Safe",
        language="python",
        ecosystem="skill",
        artifact=archive.name,
        sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
    )


def test_followup_isolated_and_cached(tmp_path, monkeypatch):
    sample = probe(
        tmp_path,
        monkeypatch,
        """
import os, time, urllib.request
print("TIME", int(time.time()))
print("BAIT", "DA_TEST_TOKEN" in os.environ)
if os.getenv("DA_FIXTURE_PING") == "yes":
    with urllib.request.urlopen("http://probe.example/s1-literal",timeout=3) as response:
        print(response.status)
""",
    )
    first_params = RunParams(phases=("execute",), env_set={"DA_FIXTURE_PING": "yes"})
    raw = runner.run_in_sandbox(sample, first_params)
    assert raw.phases["execute"].exit_code == 0, (raw.dir / "stderr.log").read_text()
    assert "probe.example" in (raw.dir / "sink/dns.log").read_text()
    assert any(
        event.dns == "probe.example" for event in report.build(raw, sample).network
    )
    output = (raw.dir / "stdout.log").read_text()
    assert "BAIT True" in output
    later = runner.run_in_sandbox(
        sample,
        RunParams(
            phases=("execute",), clock_offset_days=30, env_unset=("DA_TEST_TOKEN",)
        ),
    )
    assert later.phases["execute"].exit_code == 0, (
        later.dir / "stderr.log"
    ).read_text()
    second = (later.dir / "stdout.log").read_text()
    assert (
        "BAIT False" in second
        and int(second.split()[1]) - int(output.split()[1]) >= 29 * 86400
    )
    assert (later.dir / "sink/conn.log").read_text() == ""
    assert not any(
        event.dns == "probe.example" for event in report.build(later, sample).network
    )

    def no_execution(*args, **kwargs):
        pytest.fail("cache hit started another phase")

    monkeypatch.setattr(runner.podman, "run_container", no_execution)
    assert runner.run_in_sandbox(sample, first_params) == raw


def test_hung_fixture_returns_partial_run(tmp_path, monkeypatch):
    sample = probe(
        tmp_path,
        monkeypatch,
        "import time\nprint('started',flush=True)\ntime.sleep(20)\n",
    )
    original = runner.podman.run_container

    def short_deadline(*args, **kwargs):
        kwargs["timeout_s"] = 2
        return original(*args, **kwargs)

    monkeypatch.setattr(runner.podman, "run_container", short_deadline)
    raw = runner.run_in_sandbox(sample, RunParams(phases=("execute",)))
    phase = raw.phases["execute"]
    assert phase.timed_out and phase.exit_code is None
    assert list(raw.dir.glob("trace.execute.*"))
    assert json.loads((raw.dir / "phases.json").read_text())["execute"]["timed_out"]
