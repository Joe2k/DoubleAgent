"""Host coordination tests and harmless end-to-end phase probes."""

import hashlib
import json
import shutil
import sys
import zipfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from doubleagent.sandbox import runner
from doubleagent.schemas import RunParams, Sample

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "pkgs"


def sample(tmp_path, monkeypatch, name="npm-benign", ecosystem="npm", **kwargs):
    monkeypatch.setattr(runner, "SAMPLES", tmp_path)
    monkeypatch.setattr(runner, "RUNS", tmp_path / "runs")
    artifact = tmp_path / "fixture.zip"
    with zipfile.ZipFile(artifact, "w") as dest:
        for path in sorted((FIXTURES / name).rglob("*")):
            if path.is_file():
                dest.write(path, path.relative_to(FIXTURES / name))
    metadata = (
        {"dataset": "own"} if "dataset" in Sample.model_fields else {"source": "own"}
    )
    return Sample(
        id=f"{ecosystem}/fixture",
        ecosystem=ecosystem,
        name="fixture",
        version="1",
        label="Safe",
        **metadata,
        artifact=artifact.name,
        sha256=hashlib.sha256(artifact.read_bytes()).hexdigest(),
        language="python" if ecosystem in ("pypi", "mcp") else "js",
        **kwargs,
    )


def test_cache_returns_completed_run_only(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch)
    attempts = []

    @contextmanager
    def sink():
        log_dir = tmp_path / "sink"
        log_dir.mkdir(exist_ok=True)
        for name in ("dns.log", "conn.log"):
            (log_dir / name).touch()
        yield SimpleNamespace(log_dir=log_dir, ip="192.0.2.1", drain=lambda: None)

    def run(*args, out_dir, **kwargs):
        attempts.append(out_dir)
        if len(attempts) == 1:
            raise RuntimeError("interrupted")
        (out_dir / "phases.json").write_text(
            json.dumps(
                {"execute": {"exit_code": 0, "seconds": 0.01, "timed_out": False}}
            )
        )
        (out_dir / "trace.execute.21").write_text("+++ exited with 0 +++\n")
        (out_dir / "stdout.log").touch()
        (out_dir / "stderr.log").touch()
        return SimpleNamespace(exit_code=0, seconds=0.1, timed_out=False)

    @contextmanager
    def volume(**kwargs):
        yield "fake-volume"

    monkeypatch.setattr(runner.podman, "scratch_volume", volume, raising=False)
    monkeypatch.setattr(runner.podman, "ensure_sink", sink)
    monkeypatch.setattr(runner.podman, "run_container", run)
    params = RunParams(phases=("execute",))
    with pytest.raises(RuntimeError, match="interrupted"):
        runner.run_in_sandbox(fixture, params)
    first = runner.run_in_sandbox(fixture, params)
    assert runner.run_in_sandbox(fixture, params) == first
    assert len(attempts) == 2
    assert first.phases["execute"].exit_code == 0
    assert first.dir.name == f"{fixture.sha256[:12]}-{params.key()}"


@pytest.fixture
def isolated_phase(tmp_path, monkeypatch):
    commands = []

    @contextmanager
    def sink():
        log_dir = tmp_path / "pending-sink"
        log_dir.mkdir(exist_ok=True)

        def drain():
            (log_dir / "conn.log").write_text("final connection\n")

        yield SimpleNamespace(log_dir=log_dir, drain=drain)

    @contextmanager
    def volume(**kwargs):
        yield "fake-volume"

    def run(*args, out_dir, env, inputs, **kwargs):
        commands.append((env["DA_PHASE"], env["DA_MCP_COMMAND"], tuple(inputs)))
        return runner.podman.ContainerResult(0, False, 0.1)

    monkeypatch.setattr(runner.podman, "scratch_volume", volume)
    monkeypatch.setattr(runner.podman, "ensure_sink", sink)
    monkeypatch.setattr(runner.podman, "run_container", run)
    return commands


def test_cache_rejects_changed_launch_command(tmp_path, monkeypatch, isolated_phase):
    fixture = sample(
        tmp_path, monkeypatch, "mcp-benign", "mcp", mcp_command=["python", "server.py"]
    )
    params = RunParams(phases=("execute",))
    raw = runner.run_in_sandbox(fixture, params)
    changed = fixture.model_copy(update={"mcp_command": ["python", "other.py"]})
    with pytest.raises(ValueError, match="cache provenance"):
        runner.run_in_sandbox(changed, params)
    assert runner.run_in_sandbox(fixture, params).dir == raw.dir
    assert len(isolated_phase) == 1


def test_staging_refusal_keeps_offline_followup_phases(
    tmp_path, monkeypatch, isolated_phase
):
    fixture = sample(tmp_path, monkeypatch)

    def unsupported(_sample):
        raise ValueError("only exact npm versions can be staged")

    monkeypatch.setattr(runner, "prefetch_dependencies", unsupported)
    raw = runner.run_in_sandbox(fixture)
    assert raw.phases["install"].exit_code == 1
    assert raw.phases["import"].exit_code == raw.phases["execute"].exit_code == 0
    assert [phase for phase, _, _ in isolated_phase] == ["import", "execute"]
    assert all("/deps" not in inputs for _, _, inputs in isolated_phase)
    assert "dependency staging failed" in (raw.dir / "stderr.log").read_text()


def test_snapshots_the_sink_after_draining(tmp_path, monkeypatch, isolated_phase):
    fixture = sample(tmp_path, monkeypatch)
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("execute",)))
    assert (raw.dir / "sink/conn.log").read_text() == "final connection\n"


def test_artifact_identity_and_location(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch)
    for bad in ("../escape", "/tmp/escape"):
        with pytest.raises((ValueError, FileNotFoundError)):
            runner.artifact_path(fixture.model_copy(update={"artifact": bad}))
    with pytest.raises(ValueError, match="digest"):
        runner.artifact_path(fixture.model_copy(update={"sha256": "0" * 64}))


@pytest.fixture
def podman_ready():
    if sys.platform != "linux" or shutil.which("podman") is None:
        pytest.skip("requires rootless Linux Podman with the target image")


@pytest.mark.podman
@pytest.mark.parametrize(
    ("name", "ecosystem", "marker"),
    [
        ("npm-benign", "npm", "NPM_BIN_OK"),
        ("pypi-benign", "pypi", "PYPI_BIN_OK"),
        ("skill-benign", "skill", "SKILL_OK"),
        ("mcp-benign", "mcp", "MCP_OK"),
    ],
)
def test_benign_phases(tmp_path, monkeypatch, podman_ready, name, ecosystem, marker):
    kwargs = (
        (
            {"mcp_command": ["python3", "server.py"]}
            if "mcp_command" in Sample.model_fields
            else {"entry": ["python3", "server.py"]}
        )
        if ecosystem == "mcp"
        else {}
    )
    fixture = sample(tmp_path, monkeypatch, name, ecosystem, **kwargs)
    raw = runner.run_in_sandbox(fixture)
    assert all(p.exit_code == 0 for p in raw.phases.values()), (
        raw.dir / "stderr.log"
    ).read_text()
    assert (
        marker
        in (
            raw.dir / ("stderr.log" if ecosystem == "mcp" else "stdout.log")
        ).read_text()
    )
    assert list(raw.dir.glob("trace.*"))
    assert (raw.dir / "sink/conn.log").read_text() == ""
    if ecosystem == "mcp":
        assert json.loads((raw.dir / "mcp_tools.json").read_text())[0]["name"] == "echo"
