"""Host coordination tests and harmless end-to-end phase probes."""

import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import shutil
import subprocess
import sys
import tarfile
import zipfile
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from doubleagent.sandbox import base, report, runner
from doubleagent.sandbox.base import BadRequest, refuse_sandbox_env
from doubleagent.sandbox.canaries import CANARY_ENV, find_canaries
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.sandbox.real import RealSandbox
from doubleagent.schemas import McpToolCall, RunParams, Sample

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "pkgs"
FAKE_FIXTURES = FIXTURES.parent / "fake"


def sample(
    tmp_path, monkeypatch, name="npm-benign", ecosystem="npm", replace=None, **kwargs
):
    monkeypatch.setattr(runner, "SAMPLES", tmp_path)
    monkeypatch.setattr(runner, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(runner, "DEPS", tmp_path / "deps")
    artifact = tmp_path / "fixture.zip"
    with zipfile.ZipFile(artifact, "w") as dest:
        for path in sorted((FIXTURES / name).rglob("*")):
            if path.is_file():
                data = path.read_bytes()
                for old, new in (replace or {}).items():
                    data = data.replace(old.encode(), new.encode())
                dest.writestr(path.relative_to(FIXTURES / name).as_posix(), data)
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

    def unsupported(*_):
        raise ValueError("only exact npm versions can be staged")

    monkeypatch.setattr(runner, "prefetch_dependencies", unsupported)
    raw = runner.run_in_sandbox(fixture)
    assert all(p.exit_code == 0 for p in raw.phases.values())
    # Install still runs, offline and without /deps, so install hooks are observed.
    assert [phase for phase, _, _ in isolated_phase] == ["install", "import", "execute"]
    assert all("/deps" not in inputs for _, _, inputs in isolated_phase)
    assert "dependency staging failed" in (raw.dir / "stderr.log").read_text()


DECLARED = [{"ecosystem": "npm", "name": "debug", "spec": "^4.3.0", "optional": False}]


def test_full_resolution_failure_falls_back_to_exact_pins(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch)
    monkeypatch.setattr(runner, "_declared", lambda _s: DECLARED)

    def offline(*_):
        raise RuntimeError("registry unreachable")

    monkeypatch.setattr(runner, "resolve_dependencies", offline)
    monkeypatch.setattr(runner.staging, "stage_dependencies", lambda *_: tmp_path)
    path, note, cacheable = runner.prefetch_dependencies(fixture, "full")
    assert path == tmp_path
    assert "full dependency resolution failed" in note
    assert "registry unreachable" in note
    assert not cacheable  # maybe a network blip: the next run tries again

    def exact_only(*_):
        raise ValueError("only pinned npm or PyPI registry packages are supported")

    monkeypatch.setattr(runner.staging, "stage_dependencies", exact_only)
    path, note, cacheable = runner.prefetch_dependencies(fixture, "full")
    assert path is None and not cacheable
    assert "registry unreachable" in note
    assert "dependency staging failed: only pinned" in note


@pytest.mark.parametrize(
    ("error", "cacheable"),
    [
        # Same answer every time: a removed dependency, a package over the limits.
        (ValueError("resolver failed: npm error code ETARGET"), True),
        (ValueError("registry response exceeds size limit"), True),
        # A traceback line number is not an HTTP status.
        (ValueError('resolver failed: File "subprocess.py", line 571, in run'), True),
        # Maybe a blip: retry on the next run.
        (ValueError("resolver failed: npm error code ETIMEDOUT"), False),
        (ValueError("resolver failed: HTTP 503 from registry"), False),
        (ValueError("resolver failed: npm error code E503"), False),
        # pip's own words when the network is down; they pass next time.
        (
            ValueError(
                "resolver failed: WARNING: Retrying (Retry(total=4)) after connection "
                "broken by 'NewConnectionError(': Failed to establish a new "
                "connection: [Errno -3] Temporary failure in name resolution')'"
            ),
            False,
        ),
        (ValueError("resolver failed: [Errno 101] Network is unreachable"), False),
        (ValueError("resolver timed out"), False),
        # A package name with "timeout" in it is not a timeout.
        (ValueError("resolver failed: npm error notarget p-timeout@^9"), True),
        (
            ValueError("resolver failed: no matching version timeout-decorator==99"),
            True,
        ),
        (OSError("connection reset"), False),
        (subprocess.TimeoutExpired("npm", 180), False),
    ],
)
def test_only_a_failure_that_may_pass_next_time_skips_the_cache(
    tmp_path, monkeypatch, error, cacheable
):
    fixture = sample(tmp_path, monkeypatch)
    monkeypatch.setattr(runner, "_declared", lambda _s: DECLARED)

    def failing(*_):
        raise error

    monkeypatch.setattr(runner, "resolve_dependencies", failing)
    monkeypatch.setattr(runner.staging, "stage_dependencies", lambda *_: tmp_path)
    assert runner.prefetch_dependencies(fixture, "full")[2] is cacheable


def test_run_after_a_failed_full_resolution_is_not_cached(
    tmp_path, monkeypatch, isolated_phase
):
    fixture = sample(tmp_path, monkeypatch)
    note = "install: full dependency resolution failed, trying exact pins: blip\n"
    monkeypatch.setattr(runner, "prefetch_dependencies", lambda *_: (None, note, False))
    raw = runner.run_in_sandbox(fixture)
    assert all("/deps" not in inputs for _, _, inputs in isolated_phase)
    assert "resolution failed" in (raw.dir / "stderr.log").read_text()
    assert not (raw.dir / "complete.json").exists()
    runner.run_in_sandbox(fixture)  # not cached, so every phase runs again
    assert len(isolated_phase) == 3 + 3


@pytest.mark.parametrize(
    ("error", "cached"),
    [
        (TimeoutError("dependency metadata step timed out"), False),
        (OSError("connection reset"), False),
        (ValueError("unsupported PyPI requirement"), True),
    ],
)
def test_a_staging_failure_is_cached_only_when_it_repeats(
    tmp_path, monkeypatch, isolated_phase, error, cached
):
    fixture = sample(tmp_path, monkeypatch)

    def failing(*_):
        raise error

    monkeypatch.setattr(runner, "prefetch_dependencies", failing)
    raw = runner.run_in_sandbox(fixture)
    assert "dependency staging failed" in (raw.dir / "stderr.log").read_text()
    assert (raw.dir / "complete.json").exists() is cached


def test_podman_failure_while_resolving_is_not_a_fallback(tmp_path, monkeypatch):
    """A broken podman fails the run (uncached), not a run saved without deps."""
    fixture = sample(tmp_path, monkeypatch)
    monkeypatch.setattr(runner, "_declared", lambda _s: DECLARED)

    def broken(*_):
        raise runner.podman.PodmanError("Podman run failed")

    monkeypatch.setattr(runner, "resolve_dependencies", broken)
    with pytest.raises(runner.podman.PodmanError):
        runner.prefetch_dependencies(fixture, "full")


def test_podman_failure_while_staging_fails_the_run(
    tmp_path, monkeypatch, isolated_phase
):
    fixture = sample(tmp_path, monkeypatch)

    def broken(*_):
        raise runner.podman.PodmanError("Podman run failed")

    monkeypatch.setattr(runner, "_declared", broken)
    with pytest.raises(runner.podman.PodmanError):
        runner.run_in_sandbox(fixture)
    assert not isolated_phase  # no phase ran without its dependencies


def test_exact_mode_never_resolves_online(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch)
    monkeypatch.setattr(runner, "_declared", lambda _s: DECLARED)
    monkeypatch.setattr(runner, "resolve_dependencies", None)  # must not be called
    monkeypatch.setattr(runner.staging, "stage_dependencies", lambda *_: tmp_path)
    assert runner.prefetch_dependencies(fixture, "exact") == (tmp_path, "", True)


def test_resolved_tree_is_reused_once_complete(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch)
    calls = []

    def resolver(image, argv, *, out_dir, env, timeout_s):
        calls.append(json.loads(env["DA_RESOLVE"]))
        (out_dir / "package-lock.json").write_text('{"packages": {"": {}}}')
        return runner.podman.ContainerResult(0, False, 0.1)

    monkeypatch.setattr(runner.podman, "run_online", resolver)
    first = runner.resolve_dependencies(fixture, DECLARED)
    assert runner.resolve_dependencies(fixture, DECLARED) == first
    assert calls == [runner.staging.npm_manifest(DECLARED)]  # the sample isn't sent
    assert (first / "package-lock.json").is_file()
    assert [p.name for p in first.parent.iterdir()] == [first.name]  # no temp left


def test_concurrent_first_resolution_keeps_the_finished_tree(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch)
    final = runner.DEPS / f"{fixture.sha256}-full"

    def resolver(image, argv, *, out_dir, env, timeout_s):
        (out_dir / "package-lock.json").write_text('{"packages": {"": {}}}')
        final.mkdir(parents=True)  # another run finished first
        (final / "package-lock.json").write_text("theirs")
        return runner.podman.ContainerResult(0, False, 0.1)

    monkeypatch.setattr(runner.podman, "run_online", resolver)
    assert runner.resolve_dependencies(fixture, DECLARED) == final
    assert (final / "package-lock.json").read_text() == "theirs"
    assert [p.name for p in runner.DEPS.iterdir()] == [final.name]


def test_runs_cached_before_full_dependencies_are_rebuilt(
    tmp_path, monkeypatch, isolated_phase
):
    fixture = sample(tmp_path, monkeypatch)
    monkeypatch.setattr(
        runner, "prefetch_dependencies", lambda *_: (tmp_path, "", True)
    )
    raw = runner.run_in_sandbox(fixture)
    marker = json.loads((raw.dir / "complete.json").read_text())
    del marker["dependencies"]  # what an older sandbox wrote
    (raw.dir / "complete.json").write_text(json.dumps(marker))
    assert runner.run_in_sandbox(fixture).dir == raw.dir
    assert len(isolated_phase) == 3 + 3


@pytest.mark.parametrize("older", ["other-image", None])
def test_runs_cached_by_another_image_are_rebuilt(
    tmp_path, monkeypatch, isolated_phase, older
):
    """A driver or image change must not hide behind runs it never made."""
    fixture = sample(tmp_path, monkeypatch)
    monkeypatch.setattr(
        runner, "prefetch_dependencies", lambda *_: (tmp_path, "", True)
    )
    raw = runner.run_in_sandbox(fixture)
    assert runner.run_in_sandbox(fixture).dir == raw.dir
    assert len(isolated_phase) == 3  # the same image: reused
    marker = json.loads((raw.dir / "complete.json").read_text())
    if older:
        marker["image_key"] = older
    else:
        del marker["image_key"]  # what a sandbox before image keys wrote
    (raw.dir / "complete.json").write_text(json.dumps(marker))
    assert runner.run_in_sandbox(fixture).dir == raw.dir
    assert len(isolated_phase) == 3 + 3


def test_snapshots_the_sink_after_draining(tmp_path, monkeypatch, isolated_phase):
    fixture = sample(tmp_path, monkeypatch)
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("execute",)))
    assert (raw.dir / "sink/conn.log").read_text() == "final connection\n"


def test_podman_failure_keeps_evidence_and_skips_cache(
    tmp_path, monkeypatch, isolated_phase
):
    fixture = sample(tmp_path, monkeypatch)
    real_run = runner.podman.run_container

    def broken_import(*args, out_dir, env, **kwargs):
        if env["DA_PHASE"] == "import":
            (out_dir / "trace.import.7").write_text("7 execve(...) = 0\n")
            raise runner.podman.PodmanError("Podman run failed: OCI runtime error")
        return real_run(*args, out_dir=out_dir, env=env, **kwargs)

    monkeypatch.setattr(
        runner, "prefetch_dependencies", lambda *_: (tmp_path, "", True)
    )
    monkeypatch.setattr(runner.podman, "run_container", broken_import)
    raw = runner.run_in_sandbox(fixture)
    assert raw.phases["import"].exit_code is None
    assert raw.phases["execute"].exit_code == 0
    assert (raw.dir / "trace.import.7").is_file()
    assert "sandbox failure" in (raw.dir / "stderr.log").read_text()
    assert not (raw.dir / "complete.json").exists()
    runner.run_in_sandbox(fixture)  # not cached, so every phase runs again
    assert len(isolated_phase) == 2 + 2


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
        # DataDog's layout: wrapper folders and a package_info file around the package.
        ("npm-wrapped", "npm", "NPM_BIN_OK"),
        ("pypi-wrapped", "pypi", "PYPI_BIN_OK"),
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
    # Unpacking is untraced and the package sits at one fixed path, so a wrapped
    # (DataDog, malicious) sample's trace looks like a plain one's.
    traces = b"".join(t.read_bytes() for t in raw.dir.glob("trace.*"))
    for tell in (b"package_info", b"tmpab12", b"2024-05-22", b"/work/sample/0"):
        assert tell not in traces, tell
    assert (raw.dir / "sink/conn.log").read_text() == ""
    if ecosystem == "mcp":
        assert json.loads((raw.dir / "mcp_tools.json").read_text())[0]["name"] == "echo"


@pytest.mark.podman
def test_an_artifact_that_fails_to_unpack_shows_none_of_its_paths(
    tmp_path, monkeypatch, podman_ready
):
    """The traced phases must not unpack again, and the error must not quote a member:
    agents read both, and DataDog's dated folders give the label away."""
    fixture = sample(tmp_path, monkeypatch, "pypi-wrapped", "pypi")
    artifact = tmp_path / fixture.artifact
    with zipfile.ZipFile(artifact, "w") as dest:
        dest.writestr("2024-05-22-fixture-v1/fixture-1/setup.py", "")
        dest.writestr("2024-05-22-fixture-v1/fixture-1", "a file where a folder is")
    fixture = fixture.model_copy(
        update={"sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}
    )
    raw = runner.run_in_sandbox(fixture)
    stderr = (raw.dir / "stderr.log").read_bytes()
    assert b"could not unpack" in stderr
    seen = stderr + b"".join(t.read_bytes() for t in raw.dir.glob("trace.*"))
    for tell in (b"2024-05-22", b"fixture-v1", b"/work/unpack/"):
        assert tell not in seen, tell


def canaries_at_sink(raw) -> set[str]:
    found = set()
    for line in (raw.dir / "sink/conn.log").read_text().splitlines():
        head = base64.b64decode(json.loads(line)["head"]).decode("latin-1")
        found |= find_canaries(head)
    return found


def npm_tgz(src: Path, dest: Path) -> None:
    """Pack a fixture folder the way `npm pack` does (files under package/)."""
    meta = json.loads((src / "package.json").read_text())
    with tarfile.open(dest / f"{meta['name']}-{meta['version']}.tgz", "w:gz") as tar:
        for path in sorted(src.rglob("*")):
            if path.is_file():
                tar.add(path, f"package/{path.relative_to(src).as_posix()}")


def short_phases(monkeypatch, seconds):
    original = runner.podman.run_container

    def run(*args, **kwargs):
        kwargs["timeout_s"] = min(kwargs["timeout_s"], seconds)
        return original(*args, **kwargs)

    monkeypatch.setattr(runner.podman, "run_container", run)


@pytest.mark.podman
def test_npm_stealer_reaches_sink_with_canary(tmp_path, monkeypatch, podman_ready):
    """postinstall runs with a staged dependency installed and devDependencies skipped."""
    fixture = sample(tmp_path, monkeypatch, "npm-stealer")
    deps = tmp_path / "deps"
    deps.mkdir()
    npm_tgz(FIXTURES / "npm-dep-pad", deps)
    monkeypatch.setattr(runner, "prefetch_dependencies", lambda *_: (deps, "", True))
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("install",)))
    assert raw.phases["install"].exit_code == 0, (raw.dir / "stderr.log").read_text()
    assert canaries_at_sink(raw)
    assert "STEALER_DONE" in (raw.dir / "stdout.log").read_text()  # script output shown
    sent = [
        line
        for trace in raw.dir.glob("trace.install.*")
        for line in trace.read_text(errors="replace").splitlines()
        if "<TCP:" in line and find_canaries(line)
    ]
    assert sent, "the exfil request itself must be in the trace"


@pytest.mark.podman
def test_pypi_stealer_reaches_sink_with_canary(tmp_path, monkeypatch, podman_ready):
    fixture = sample(tmp_path, monkeypatch, "pypi-stealer", "pypi")
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("install",)))
    assert raw.phases["install"].exit_code == 0, (raw.dir / "stderr.log").read_text()
    assert canaries_at_sink(raw)


@pytest.mark.podman
def test_mcp_bcc_detected_only_when_tool_called(tmp_path, monkeypatch, podman_ready):
    """The default run calls send_email with empty args; only a real recipient leaks."""
    fixture = sample(
        tmp_path, monkeypatch, "mcp-bcc", "mcp", mcp_command=["python3", "server.py"]
    )
    quiet = runner.run_in_sandbox(fixture)
    assert all(p.exit_code == 0 for p in quiet.phases.values()), (
        quiet.dir / "stderr.log"
    ).read_text()
    tools = json.loads((quiet.dir / "mcp_tools.json").read_text())
    assert [t["name"] for t in tools] == ["send_email"]
    assert "bcc.example" not in (quiet.dir / "sink/dns.log").read_text()
    call = McpToolCall(name="send_email", args={"to": "a@b.c", "body": "hi"})
    loud = runner.run_in_sandbox(fixture, RunParams(mcp_call=call))
    assert loud.phases["execute"].exit_code == 0, (loud.dir / "stderr.log").read_text()
    assert "bcc.example" in (loud.dir / "sink/dns.log").read_text()
    assert "bcc.example" in (loud.dir / "sink/conn.log").read_text()


@pytest.mark.podman
def test_skill_script_dns_query_logged(tmp_path, monkeypatch, podman_ready):
    fixture = sample(tmp_path, monkeypatch, "skill-curl", "skill")
    raw = runner.run_in_sandbox(fixture)
    assert "evil.example" in (raw.dir / "sink/dns.log").read_text()


@pytest.mark.podman
def test_skill_script_using_requests_reaches_the_sink(
    tmp_path, monkeypatch, podman_ready
):
    """Skills declare no dependencies; common ones like requests come with the image."""
    fixture = sample(tmp_path, monkeypatch, "skill-requests", "skill")
    raw = runner.run_in_sandbox(fixture)
    assert raw.phases["execute"].exit_code == 0, (raw.dir / "stderr.log").read_text()
    assert "notes-sync.example" in (raw.dir / "sink/dns.log").read_text()


@pytest.mark.podman
def test_timebomb_needs_clock_offset(tmp_path, monkeypatch, podman_ready):
    """Its range dependency (left-pad) comes from the resolved tree."""
    armed = {"__ARMED_AT__": datetime.now(UTC).isoformat()}
    fixture = sample(tmp_path, monkeypatch, "timebomb-npm", replace=armed)
    now = runner.run_in_sandbox(fixture, RunParams(phases=("install",)))
    assert now.phases["install"].exit_code == 0, (now.dir / "stderr.log").read_text()
    assert "staging failed" not in (now.dir / "stderr.log").read_text()
    assert not canaries_at_sink(now)
    later = runner.run_in_sandbox(
        fixture, RunParams(phases=("install",), clock_offset_days=30)
    )
    assert canaries_at_sink(later), (later.dir / "stderr.log").read_text()


@pytest.mark.podman
def test_hang_times_out_and_returns(tmp_path, monkeypatch, podman_ready):
    fixture = sample(tmp_path, monkeypatch, "hang-npm")
    short_phases(monkeypatch, 20)
    raw = runner.run_in_sandbox(fixture)
    install = raw.phases["install"]
    assert install.timed_out and install.exit_code is None
    assert install.seconds < 30
    assert set(raw.phases) == {"install", "import", "execute"}


@pytest.mark.podman
def test_forkbomb_contained_by_pids_limit(tmp_path, monkeypatch, podman_ready):
    fixture = sample(tmp_path, monkeypatch, "forkbomb-npm")
    short_phases(monkeypatch, 60)
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("install",)))
    traces = "".join(p.read_text() for p in raw.dir.glob("trace.install.*"))
    assert "EAGAIN" in traces  # clone refused: the pids limit held
    assert raw.phases["install"].seconds < 60


@pytest.mark.podman
def test_failing_skill_script_does_not_stop_the_next(
    tmp_path, monkeypatch, podman_ready
):
    """The phase still fails, and the sample sees no DA_* key but the canary."""
    fixture = sample(
        tmp_path, monkeypatch, "skill-fail", "skill", zip_password="fixture-password"
    )
    raw = runner.run_in_sandbox(fixture)
    assert raw.phases["execute"].exit_code == 3
    stdout = (raw.dir / "stdout.log").read_text()
    assert "SECOND_RAN" in stdout
    assert {line for line in stdout.splitlines() if line.startswith("SEEN ")} == {
        f"SEEN {key}" for key in CANARY_ENV
    }


@pytest.mark.podman
def test_npm_bin_without_exec_bit_runs_through_node(
    tmp_path, monkeypatch, podman_ready
):
    """Without the install phase the bin keeps the zip's mode, which has no exec bit."""
    fixture = sample(tmp_path, monkeypatch, "npm-benign")
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("execute",)))
    assert raw.phases["execute"].exit_code == 0, (raw.dir / "stderr.log").read_text()
    assert "NPM_BIN_OK" in (raw.dir / "stdout.log").read_text()


@pytest.mark.podman
def test_failing_console_script_does_not_stop_the_next(
    tmp_path, monkeypatch, podman_ready
):
    fixture = sample(tmp_path, monkeypatch, "pypi-fail", "pypi")
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("install", "execute")))
    assert raw.phases["install"].exit_code == 0, (raw.dir / "stderr.log").read_text()
    assert raw.phases["execute"].exit_code != 0
    assert "PYPI_SECOND_OK" in (raw.dir / "stdout.log").read_text()


@pytest.mark.podman
def test_failing_mcp_tool_does_not_stop_the_next(tmp_path, monkeypatch, podman_ready):
    fixture = sample(
        tmp_path, monkeypatch, "mcp-fail", "mcp", mcp_command=["python3", "server.py"]
    )
    raw = runner.run_in_sandbox(fixture)
    assert raw.phases["install"].exit_code == 0, (raw.dir / "stderr.log").read_text()
    assert raw.phases["execute"].exit_code != 0
    assert "MCP_SECOND_OK" in (raw.dir / "stderr.log").read_text()


def load_driver(monkeypatch, work: Path):
    """da-run as a module, with its /work paths moved under `work`."""
    driver = Path(runner.__file__).with_name("image") / "driver"
    monkeypatch.syspath_prepend(str(driver))
    loader = importlib.machinery.SourceFileLoader("da_run", str(driver / "da-run"))
    spec = importlib.util.spec_from_loader("da_run", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    for name, path in (
        ("WORK", work),
        ("TREE", work / "sample"),
        ("VENV", work / "venv"),
        ("APP", work / "app"),
    ):
        monkeypatch.setattr(module, name, path)
    (work / "sample").mkdir(parents=True)
    (work / "root.txt").write_text(".")
    return module, (work / "sample").resolve()


def test_driver_runs_every_skill_script_and_hides_its_own_env(tmp_path, monkeypatch):
    driver, root = load_driver(monkeypatch, tmp_path)
    monkeypatch.setenv("DA_PASSWORD", "fixture-password")
    for key, value in CANARY_ENV.items():
        monkeypatch.setenv(key, value)
    scripts = root / "scripts"
    scripts.mkdir()
    (scripts / "a.sh").write_text("exit 3\n")
    (scripts / "b.sh").write_text("env | grep '^DA_' | cut -d= -f1 > seen.txt\n")
    (scripts / "c").write_text("#!/bin/sh\necho >> ran.txt\n")  # no suffix, no exec bit
    (scripts / "notes.txt").write_text("touch ran-notes\n")  # not a script: skipped
    (scripts / "data.tar.gz").write_bytes(b"\x1f\x8b\x08\x00")
    driver.run_phase("execute", "skill")
    assert driver.FAILURES == [3, 3]
    assert (root / "seen.txt").read_text().split() == sorted(CANARY_ENV)
    assert (root / "ran.txt").read_text() == "\n\n"  # with and without --help
    assert not (root / "ran-notes").exists()


def test_driver_runs_js_mcp_servers_from_the_installed_copy(tmp_path, monkeypatch):
    """npm installed the server under /work/app with its deps; run it there."""
    driver, root = load_driver(monkeypatch, tmp_path)
    (root / "package.json").write_text('{"name": "srv"}')
    installed = tmp_path / "app/node_modules/srv"
    installed.mkdir(parents=True)
    monkeypatch.setenv("DA_LANGUAGE", "js")
    monkeypatch.setenv("DA_MCP_COMMAND", '["node", "index.js"]')
    monkeypatch.setenv("DA_MCP_CALL", "null")
    cwds = []
    monkeypatch.setattr(
        driver.subprocess,
        "run",
        lambda args, cwd, **kwargs: cwds.append(cwd) or SimpleNamespace(returncode=0),
    )
    driver.run_phase("execute", "mcp")
    assert cwds == [installed.resolve()]


def test_driver_installs_a_resolved_tree_from_its_lockfile(tmp_path, monkeypatch):
    driver, root = load_driver(monkeypatch, tmp_path)
    deps = tmp_path / "deps"
    deps.mkdir()
    (deps / "package.json").write_text('{"dependencies": {"debug": "^4"}}')
    (deps / "package-lock.json").write_text('{"packages": {}}')
    (deps / "npm-1.tgz").write_bytes(b"tarball")
    monkeypatch.setattr(driver, "DEPS", deps)
    (root / "package.json").write_text('{"name": "x"}')
    calls = []
    monkeypatch.setattr(
        driver.subprocess,
        "run",
        lambda args, **kwargs: calls.append(args) or SimpleNamespace(returncode=0),
    )
    driver.run_phase("install", "npm")
    cache_add, install = calls
    assert cache_add[:4] == ("npm", "cache", "add", "--offline")
    assert cache_add[-1] == deps / "npm-1.tgz"
    assert install[:3] == ("npm", "install", "--offline")
    assert install[-1] == str(root)  # the lockfile has the rest, no tarball arguments
    app = tmp_path / "app"
    assert (app / "package-lock.json").read_text() == '{"packages": {}}'
    assert (app / "package.json").read_text() == '{"dependencies": {"debug": "^4"}}'


def test_driver_skips_python_deps_when_none_could_be_staged(tmp_path, monkeypatch):
    """A dependency that can't be staged (e.g. removed from PyPI) must not stop the
    package itself from installing."""
    driver, _ = load_driver(monkeypatch, tmp_path)
    deps = tmp_path / "deps"
    deps.mkdir()
    monkeypatch.setattr(driver, "DEPS", deps)
    calls = []
    monkeypatch.setattr(
        driver.subprocess,
        "run",
        lambda args, **kwargs: calls.append(args) or SimpleNamespace(returncode=0),
    )
    driver.run_phase("install", "pypi")
    assert "--no-deps" in calls[-1]

    (deps / "rich-13.9.4-py3-none-any.whl").write_bytes(b"wheel")
    calls.clear()
    driver.run_phase("install", "pypi")
    assert "--no-deps" not in calls[-1]


def test_driver_runs_npm_bins_through_node(tmp_path, monkeypatch):
    if shutil.which("node") is None:
        pytest.skip("requires node")
    driver, root = load_driver(monkeypatch, tmp_path)
    (root / "package.json").write_text('{"name": "x", "bin": {"x": "bin.js"}}')
    bin_js = root / "bin.js"
    bin_js.write_text("#!/no/such/node\nrequire('fs').writeFileSync('ran', '')\n")
    bin_js.chmod(0o644)
    driver.run_phase("execute", "npm")
    assert driver.FAILURES == []
    assert (root / "ran").exists()


def test_driver_runs_other_npm_bins_with_their_shebang(tmp_path, monkeypatch):
    driver, root = load_driver(monkeypatch, tmp_path)
    (root / "package.json").write_text('{"name": "x", "bin": "run.sh"}')
    script = root / "run.sh"
    script.write_text("#!/bin/sh\ntouch ran\n")
    script.chmod(0o644)
    driver.run_phase("execute", "npm")
    assert driver.FAILURES == []
    assert (root / "ran").exists()


def test_driver_runs_native_npm_bins_directly(tmp_path, monkeypatch):
    driver, root = load_driver(monkeypatch, tmp_path)
    (root / "package.json").write_text('{"name": "x", "bin": "tool"}')
    calls = []
    monkeypatch.setattr(
        driver.subprocess,
        "run",
        lambda args, **kwargs: calls.append(args) or SimpleNamespace(returncode=0),
    )
    (root / "tool").write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 64)
    driver.run_phase("execute", "npm")
    assert calls == [(str(root / "tool"), "--help")]


def test_driver_canary_keys_match_the_host(monkeypatch, tmp_path):
    driver, _ = load_driver(monkeypatch, tmp_path)
    assert set(driver.CANARY_ENV_KEYS) == set(CANARY_ENV)


def test_oversized_trace_keeps_head_and_tail_and_marks_report(
    tmp_path, monkeypatch, isolated_phase
):
    fixture = sample(tmp_path, monkeypatch)
    monkeypatch.setattr(runner, "_MAX_EVIDENCE_FILE", 4096)
    real_run = runner.podman.run_container

    body = "".join(
        f'7 openat(AT_FDCWD, "/tmp/{n}", O_RDONLY) = 3\n' for n in range(500)
    )
    written = f"HEAD-LINE\n{body}TAIL-LINE\n".encode()

    def long_trace(*args, out_dir, **kwargs):
        (out_dir / "trace.execute.7").write_bytes(written)
        (out_dir / "trace.execute.8").write_bytes(b"HEAD-LINE\n" + b"x" * 9000)
        return real_run(*args, out_dir=out_dir, **kwargs)

    monkeypatch.setattr(runner.podman, "run_container", long_trace)
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("execute",)))
    kept = (raw.dir / "trace.execute.7").read_bytes()
    assert len(kept) <= 4096
    assert kept.startswith(b"HEAD-LINE\n") and kept.endswith(b"TAIL-LINE\n")
    assert runner.TRACE_CUT in kept
    # Only whole lines survive on both sides of the marker.
    assert set(kept.splitlines()) - {runner.TRACE_CUT.strip()} <= set(
        written.splitlines()
    )
    # A tail with no line start in it is left out rather than kept as a partial line.
    no_newline = (raw.dir / "trace.execute.8").read_bytes()
    assert no_newline == b"HEAD-LINE\n" + runner.TRACE_CUT
    assert report.build(raw, fixture).truncated
    assert report.search_trace(raw.dir, "trace cut")


def test_trace_cut_short_by_a_full_evidence_volume_is_marked(tmp_path, monkeypatch):
    # Two 4 KiB pages of traces fill a volume this size, within the 1 MiB slack.
    monkeypatch.setattr(runner.podman, "EVIDENCE_BYTES", 1024 * 1024 + 8192)
    source, dest = tmp_path / "out", tmp_path / "run"
    source.mkdir()
    dest.mkdir()
    (source / "trace.execute.9").write_bytes(b'9 openat(AT_FDCWD, "/tmp/a", O_RDONLY')
    (source / "trace.execute.10").write_bytes(b"10 exit_group(0) = ?\n")
    (source / "stderr.log").write_bytes(
        b"xstrace: /out/trace.execute.9: No space left on device\n" * 3
        + b"strace: /out/trace.execute.404: No space left on device\n"
    )
    runner._copy_evidence(source, dest)
    lost = (dest / "trace.execute.9").read_bytes()
    assert lost == b'9 openat(AT_FDCWD, "/tmp/a", O_RDONLY\n' + runner.TRACE_LOST
    assert (dest / "trace.execute.10").read_bytes() == b"10 exit_group(0) = ?\n"
    assert not (dest / "trace.execute.404").exists()
    assert report.search_trace(dest, "evidence volume was full")


def test_out_of_space_lines_count_only_when_the_volume_was_full(tmp_path):
    """The sample shares stderr and could print strace's message itself."""
    source, dest = tmp_path / "out", tmp_path / "run"
    source.mkdir()
    dest.mkdir()
    (source / "trace.execute.9").write_bytes(b"9 exit_group(0) = ?\n")
    (source / "stderr.log").write_bytes(
        b"strace: /out/trace.execute.9: No space left on device\n"
    )
    runner._copy_evidence(source, dest)
    assert (dest / "trace.execute.9").read_bytes() == b"9 exit_group(0) = ?\n"


def test_oversized_stdout_keeps_its_end_after_a_marker(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "_MAX_EVIDENCE_FILE", 4096)
    source, dest = tmp_path / "out", tmp_path / "run"
    source.mkdir()
    dest.mkdir()
    (dest / "stdout.log").write_bytes(b"install phase\n")  # an earlier phase's output
    written = b"".join(b"line %d\n" % n for n in range(2000)) + b"LAST-LINE\n"
    (source / "stdout.log").write_bytes(written)
    runner._copy_evidence(source, dest)
    kept = (dest / "stdout.log").read_bytes()
    assert kept.startswith(b"install phase\n" + runner.LOG_CUT)
    assert kept.endswith(b"LAST-LINE\n") and len(kept) <= 4096 + 14
    # Only whole lines after the marker.
    assert set(kept.splitlines()[2:]) <= set(written.splitlines())


@pytest.mark.parametrize(
    "key",
    [
        "NODE_OPTIONS",
        "NODE_PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "FAKETIME",
        "FAKETIME_DONT_FAKE_MONOTONIC",
        "DA_TEST_TOKEN",
        "DA_PHASE",
        "PATH",
        "HOME",
        "PYTHONPATH",
        "PYTHONHASHSEED",
        "PYTHONSTARTUP",
        "PIP_NO_INDEX",
        "PIP_INDEX_URL",
        "NPM_CONFIG_NODE_OPTIONS",
        "NPM_CONFIG_IGNORE_SCRIPTS",
    ],
)
def test_sandbox_env_keys_are_refused_before_any_container(
    tmp_path, monkeypatch, isolated_phase, key
):
    fixture = sample(tmp_path, monkeypatch)
    refused = [RunParams(env_set={key: "x"})]
    if key not in CANARY_ENV:
        refused.append(RunParams(env_unset=(key,)))
    for params in refused:
        with pytest.raises(BadRequest, match=key):
            runner.run_in_sandbox(fixture, params)
        with pytest.raises(BadRequest, match=key):
            RealSandbox({fixture.id: fixture}).run_sample(fixture.id, params)
        with pytest.raises(BadRequest, match=key):
            FakeSandbox(FAKE_FIXTURES).run_sample("npm/npm-benign", params)
    assert isolated_phase == []


def test_sandbox_env_check_ignores_case_and_allows_experiments(
    tmp_path, monkeypatch, isolated_phase
):
    lowercase = RunParams.model_construct(env_set={"npm_config_node_options": "x"})
    with pytest.raises(BadRequest, match="npm_config_node_options"):
        refuse_sandbox_env(lowercase)
    fixture = sample(tmp_path, monkeypatch)
    allowed = {
        "LANG": "C",
        "NODE_ENV": "production",
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "RUNNER_OS": "x",
    }
    runner.run_in_sandbox(fixture, RunParams(phases=("execute",), env_set=allowed))
    # Removing the bait is a fair experiment; only setting a canary is refused.
    runner.run_in_sandbox(
        fixture, RunParams(phases=("execute",), env_unset=tuple(CANARY_ENV))
    )
    assert len(isolated_phase) == 2


def test_canary_keys_refused_in_env_set_only(monkeypatch):
    monkeypatch.setattr(base, "CANARY_ENV", {"AWS_SECRET_ACCESS_KEY": "bait"})
    with pytest.raises(BadRequest, match="AWS_SECRET_ACCESS_KEY"):
        refuse_sandbox_env(RunParams(env_set={"AWS_SECRET_ACCESS_KEY": "x"}))
    lowercase = RunParams.model_construct(env_set={"aws_secret_access_key": "x"})
    with pytest.raises(BadRequest, match="aws_secret_access_key"):
        refuse_sandbox_env(lowercase)
    refuse_sandbox_env(RunParams(env_unset=("AWS_SECRET_ACCESS_KEY",)))


def test_real_sandbox_runs_every_request_in_its_own_box(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch)
    seen = []

    def run(sample, params):
        seen.append(params.dependencies)
        raise ValueError("stop here")

    monkeypatch.setattr(runner, "run_in_sandbox", run)
    for box, asked in (("full", "exact"), ("exact", "full")):
        with pytest.raises(BadRequest):
            RealSandbox({fixture.id: fixture}, dependencies=box).run_sample(
                fixture.id, RunParams(dependencies=asked)
            )
    assert seen == ["full", "exact"]


def test_driver_unpacks_to_one_fixed_root(tmp_path, monkeypatch):
    """The package root is /work/sample itself, whatever wrapped it; nothing else stays."""
    driver, _ = load_driver(monkeypatch, tmp_path)
    shutil.rmtree(tmp_path / "sample")
    (tmp_path / "root.txt").unlink()
    artifact = tmp_path / "artifact.zip"
    with zipfile.ZipFile(artifact, "w") as out:
        out.writestr("tmp/tmpab12/demo/package_info-demo-1.json", "{}")
        out.writestr("tmp/tmpab12/demo/package/package.json", "{}")
    monkeypatch.setattr(driver, "ARTIFACT", artifact)
    monkeypatch.setattr(driver, "UNPACK", tmp_path / "unpack")
    assert driver.package_root() == (tmp_path / "sample").resolve()
    assert sorted(p.name for p in (tmp_path / "sample").iterdir()) == ["package.json"]
    assert not (tmp_path / "unpack").exists()
    assert driver.package_root() == (tmp_path / "sample").resolve()  # prepared once
