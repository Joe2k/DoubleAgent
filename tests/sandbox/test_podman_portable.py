"""The sandbox works under a podman machine VM that shares only the data folder."""

import subprocess
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest

from doubleagent.sandbox import paths, podman, runner
from doubleagent.schemas import Sample


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("DOUBLEAGENT_HOME", str(tmp_path))
    return tmp_path


def test_seccomp_profile_is_staged_in_the_data_folder(home):
    packaged = (podman.PACKAGE / "image/seccomp.json").read_bytes()
    staged = podman.seccomp_profile()
    assert staged == home / "seccomp.json"
    assert staged.read_bytes() == packaged
    assert staged.stat().st_mode & 0o777 == 0o644

    staged.write_text("stale")
    assert podman.seccomp_profile().read_bytes() == packaged

    before = staged.stat().st_mtime_ns
    podman.seccomp_profile()
    assert staged.stat().st_mtime_ns == before


def test_hardening_uses_the_staged_profile(home):
    assert f"--security-opt=seccomp={home}/seccomp.json" in podman._hardening()


def test_seccomp_staging_is_safe_across_threads(home):
    packaged = (podman.PACKAGE / "image/seccomp.json").read_bytes()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: podman.seccomp_profile(), range(8)))
    assert results == [home / "seccomp.json"] * 8
    assert (home / "seccomp.json").read_bytes() == packaged
    assert [p.name for p in home.iterdir()] == ["seccomp.json"]


def test_file_size_limit_is_set_by_a_shell_wrapper(monkeypatch, tmp_path):
    starts = []

    def fake_run(command, **kwargs):
        if "start" in command:
            starts.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(podman, "_podman", lambda *args: "")
    podman._execute("img", ["true"], tmp_path, {}, 5, None, None, None, None)

    command, kwargs = starts[0]
    assert command[:4] == ["sh", "-c", 'ulimit -f 131072 && exec "$@"', "sh"]
    assert command[4:7] == ["podman", "start", "--attach"]
    assert "prlimit" not in command
    assert "preexec_fn" not in kwargs


def bind_mount_sources(argv):
    values = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-v"]
    return [Path(v.split(":")[0]) for v in values if v.startswith("/")]


def test_the_sink_log_folder_is_mounted_from_the_scratch_dir(monkeypatch, home):
    calls = []
    monkeypatch.setattr(podman, "require_rootless_podman", lambda: None)
    monkeypatch.setattr(podman, "_podman", lambda *args: calls.append(args) or "")
    monkeypatch.setattr(
        subprocess, "run", lambda c, **k: subprocess.CompletedProcess(c, 0)
    )
    with podman.ensure_sink():
        pass
    sources = [s for argv in calls for s in bind_mount_sources(list(argv))]
    assert sources
    assert all(s.is_relative_to(home) for s in sources)


def test_the_metadata_output_folder_is_in_the_scratch_dir(monkeypatch, home):
    seen = []

    @contextmanager
    def sink():
        yield None

    def run_container(*args, out_dir, **kwargs):
        seen.append(out_dir)
        raise StopIteration

    monkeypatch.setattr(runner.podman, "ensure_sink", sink)
    monkeypatch.setattr(runner.podman, "run_container", run_container)
    monkeypatch.setattr(runner, "artifact_path", lambda sample: home)
    sample = Sample(
        id="npm/fixture",
        ecosystem="npm",
        name="fixture",
        version="1",
        label="Safe",
        dataset="own",
        artifact="fixture.zip",
        sha256="0" * 64,
        language="js",
    )
    with pytest.raises(StopIteration):
        runner._declared(sample)
    assert seen[0].is_relative_to(paths.scratch_dir())
