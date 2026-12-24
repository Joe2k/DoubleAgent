"""The sandbox works under a podman machine VM that shares only the data folder."""

import ast
import resource
import subprocess
from pathlib import Path

import pytest

from doubleagent.sandbox import podman, runner


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("DOUBLEAGENT_HOME", str(tmp_path))
    return tmp_path


def test_seccomp_profile_is_staged_in_the_data_folder(home):
    packaged = (podman.PACKAGE / "image/seccomp.json").read_bytes()
    staged = podman.seccomp_profile()
    assert staged == home / "seccomp.json"
    assert staged.read_bytes() == packaged

    staged.write_text("stale")
    assert podman.seccomp_profile().read_bytes() == packaged

    before = staged.stat().st_mtime_ns
    podman.seccomp_profile()
    assert staged.stat().st_mtime_ns == before


def test_hardening_uses_the_staged_profile(home):
    assert f"--security-opt=seccomp={home}/seccomp.json" in podman._hardening()


def test_file_size_limit_is_set_without_prlimit(monkeypatch, tmp_path):
    starts = []

    def fake_run(command, **kwargs):
        if command[:2] == ["podman", "start"]:
            starts.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0)

    limits = []
    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(podman, "_podman", lambda *args: "")
    monkeypatch.setattr(resource, "setrlimit", lambda *args: limits.append(args))
    podman._execute("img", ["true"], tmp_path, {}, 5, None, None, None, None)

    command, kwargs = starts[0]
    assert "prlimit" not in command
    kwargs["preexec_fn"]()
    assert limits == [(resource.RLIMIT_FSIZE, (67108864, 67108864))]


@pytest.mark.parametrize("module", [podman, runner])
def test_mounted_temp_folders_live_in_the_scratch_dir(module):
    calls = [
        node
        for node in ast.walk(ast.parse(Path(module.__file__).read_text()))
        if isinstance(node, ast.Call)
        and ast.unparse(node.func)
        in ("tempfile.TemporaryDirectory", "tempfile.mkdtemp")
        and "da-" in ast.unparse(node)
    ]
    assert calls
    for call in calls:
        assert "dir=scratch_dir()" in ast.unparse(call)
