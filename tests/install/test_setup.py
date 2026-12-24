import os
import stat
import subprocess
from types import SimpleNamespace

import pytest

from doubleagent.install import cache, setup
from doubleagent.sandbox import podman


class FakeRun:
    """Records each command; `machine` is None (missing), "stopped" or "running"."""

    def __init__(self, machine: str | None = "running") -> None:
        self.machine = machine
        self.calls: list[list[str]] = []

    def __call__(
        self, argv: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        if argv[:3] == ["podman", "machine", "inspect"]:
            if self.machine is None:
                return subprocess.CompletedProcess(argv, 125, stdout="")
            return subprocess.CompletedProcess(argv, 0, stdout=self.machine + "\n")
        return subprocess.CompletedProcess(argv, 0, stdout="")


@pytest.fixture
def world(tmp_path, monkeypatch):
    """Dedicated data, config and cache folders; podman, build and check faked."""
    data = tmp_path / "data"
    monkeypatch.setenv("DOUBLEAGENT_HOME", str(data))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for name in ("CONTAINER_CONNECTION", "DOUBLEAGENT_ARCH"):
        monkeypatch.setenv(name, "")  # so setup's own changes are undone afterwards
        monkeypatch.delenv(name)
    monkeypatch.setattr(setup.shutil, "which", lambda name: "/usr/bin/podman")
    monkeypatch.setattr(setup.observed, "require_rootless_podman", lambda: None)
    monkeypatch.setattr(podman, "build_images", lambda: None)
    verdict = SimpleNamespace(label="Safe", name="ms", version="2.1.3")
    monkeypatch.setattr(setup.hook, "check_package", lambda spec: verdict)
    return SimpleNamespace(
        data=data, config=tmp_path / "config" / "doubleagent" / "env"
    )


def go(run=None, **kwargs) -> int:
    kwargs.setdefault("ask", lambda prompt: "sk-test")
    kwargs.setdefault("system", lambda: "Darwin")
    kwargs.setdefault("has_kvm", lambda: True)
    return setup.setup(run=run or FakeRun(), **kwargs)


def test_no_podman_prints_the_install_command_and_fails(world, monkeypatch, capsys):
    monkeypatch.setattr(setup.shutil, "which", lambda name: None)
    assert go(system=lambda: "Darwin") == 1
    assert "brew install podman" in capsys.readouterr().out
    assert go(system=lambda: "Linux") == 1
    assert "sudo apt install podman" in capsys.readouterr().out


def test_creates_the_dedicated_machine_sharing_one_folder(world):
    run = FakeRun(machine=None)
    assert go(run) == 0
    init = next(c for c in run.calls if c[:3] == ["podman", "machine", "init"])
    assert init == [
        "podman",
        "machine",
        "init",
        "doubleagent",
        "--volume",
        f"{world.data}:{world.data}",
    ]
    assert ["podman", "machine", "start", "doubleagent"] in run.calls
    assert world.data.is_dir()


def test_a_stopped_machine_is_started_not_recreated(world):
    run = FakeRun(machine="stopped")
    assert go(run) == 0
    assert ["podman", "machine", "start", "doubleagent"] in run.calls
    assert not any(c[:3] == ["podman", "machine", "init"] for c in run.calls)


def test_a_running_machine_is_left_alone(world):
    run = FakeRun(machine="running")
    assert go(run) == 0
    assert not any(
        c[:3] in (["podman", "machine", "start"], ["podman", "machine", "init"])
        for c in run.calls
    )


def test_without_kvm_on_linux_says_what_to_do(world, capsys):
    run = FakeRun(machine=None)
    assert go(run, system=lambda: "Linux", has_kvm=lambda: False) == 1
    out = capsys.readouterr().out
    assert "KVM" in out and "CONTAINER_CONNECTION" in out and "container wall" in out
    assert run.calls == []


def test_the_rest_of_the_run_goes_through_the_machine(world):
    assert go() == 0
    assert os.environ["CONTAINER_CONNECTION"] == "doubleagent"
    assert os.environ["DOUBLEAGENT_ARCH"] == "host"


def test_podman_not_rootless_through_the_machine_fails_plainly(
    world, monkeypatch, capsys
):
    def refuse() -> None:
        raise RuntimeError("This fixture requires rootless Podman")

    monkeypatch.setattr(setup.observed, "require_rootless_podman", refuse)
    assert go() == 1
    assert "rootless" in capsys.readouterr().out


def test_a_failed_image_build_returns_1(world, monkeypatch, capsys):
    def fail() -> None:
        raise subprocess.CalledProcessError(1, "podman")

    monkeypatch.setattr(podman, "build_images", fail)
    assert go() == 1
    assert "image" in capsys.readouterr().out


def test_key_is_written_with_mode_600_in_a_700_folder(world):
    assert go() == 0
    assert stat.S_IMODE(world.config.stat().st_mode) == 0o600
    assert stat.S_IMODE(world.config.parent.stat().st_mode) == 0o700
    lines = world.config.read_text().splitlines()
    assert "OPENROUTER_API_KEY=sk-test" in lines
    assert "DOUBLEAGENT_ARCH=host" in lines
    assert "CONTAINER_CONNECTION=doubleagent" in lines


def test_the_key_is_never_printed(world, capsys):
    assert go() == 0
    captured = capsys.readouterr()
    assert "sk-test" not in captured.out + captured.err


def test_existing_key_is_kept_unless_replaced(world, capsys):
    world.config.parent.mkdir(parents=True)
    world.config.write_text("OPENROUTER_API_KEY=sk-old\n")

    def never(prompt: str) -> str:
        raise AssertionError("must not ask")

    assert go(ask=never) == 0
    assert "Keeping your saved OpenRouter key." in capsys.readouterr().out
    assert "sk-old" in world.config.read_text()
    assert go(replace_key=True) == 0
    assert "OPENROUTER_API_KEY=sk-test" in world.config.read_text()
    assert "sk-old" not in world.config.read_text()


def test_other_config_lines_are_preserved(world):
    world.config.parent.mkdir(parents=True)
    world.config.write_text("# mine\nOTHER=1\nOPENROUTER_API_KEY=sk-old\n")
    assert go(replace_key=True) == 0
    lines = world.config.read_text().splitlines()
    assert "# mine" in lines and "OTHER=1" in lines
    assert sum(line.startswith("OPENROUTER_API_KEY=") for line in lines) == 1


def test_an_empty_key_is_refused(world, capsys):
    assert go(ask=lambda prompt: "  ") == 1
    assert "key" in capsys.readouterr().out
    assert not world.config.exists()


def test_the_test_check_prints_the_verdict(world, capsys):
    assert go() == 0
    out = capsys.readouterr().out
    assert "Safe" in out and "ms" in out and "Next: add the Claude Code plugin" in out


def test_skip_test_does_not_check(world, monkeypatch):
    def boom(spec):
        raise AssertionError("must not check")

    monkeypatch.setattr(setup.hook, "check_package", boom)
    assert go(skip_test=True) == 0


def test_a_failing_test_check_returns_1(world, monkeypatch, capsys):
    def boom(spec):
        raise RuntimeError("podman exploded")

    monkeypatch.setattr(setup.hook, "check_package", boom)
    assert go() == 1
    assert "podman exploded" in capsys.readouterr().out


@pytest.mark.parametrize("where", ["repo", "home", "parent_of_home", "config", "cache"])
def test_a_data_folder_that_is_not_dedicated_is_refused(
    world, monkeypatch, tmp_path, capsys, where
):
    home = tmp_path / "home"
    folder = {
        "repo": tmp_path / "checkout",
        "home": home,
        "parent_of_home": tmp_path,
        "config": world.config.parent,
        "cache": cache.home(),
    }[where]
    folder.mkdir(parents=True, exist_ok=True)
    if where == "repo":
        (folder / "pyproject.toml").write_text("")
    monkeypatch.setenv("DOUBLEAGENT_HOME", str(folder))
    run = FakeRun()
    assert go(run) == 1
    out = capsys.readouterr().out
    assert "must hold only DoubleAgent data" in out and "DOUBLEAGENT_HOME" in out
    assert run.calls == []
