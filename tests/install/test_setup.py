import io
import json
import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from doubleagent import cli
from doubleagent.install import cache, setup
from doubleagent.sandbox import podman

MACHINE_CMD = ["podman", "machine"]


def _mount(source: str, target: str) -> dict:
    return {
        "Source": source,
        "Target": target,
        "Type": "virtiofs",
        "ReadOnly": False,
        "Tag": "vol0",
    }


class FakeRun:
    """Records each command. `machine` is None (missing), or the state to report.

    `mounts` default to the one right mount and are written to the machine's config
    file, as podman does (inspect itself does not print them); `config_text`
    replaces that file's text. `fail` names a machine subcommand
    ("init", "start", "inspect") that exits 1.
    """

    def __init__(
        self,
        data,
        machine="running",
        mounts=None,
        fail=None,
        garbage=None,
        config_text=None,
    ) -> None:
        self.garbage = garbage  # text podman prints instead of JSON
        self.data = str(data)
        self.machine = machine
        self.mounts = [(self.data, self.data)] if mounts is None else mounts
        self.fail = fail
        self.calls: list[list[str]] = []
        self.config_dir = Path(data).parent / "machine-config"
        self.config_dir.mkdir(exist_ok=True)
        if config_text is None:
            config_text = json.dumps({"Mounts": [_mount(s, t) for s, t in self.mounts]})
        (self.config_dir / "doubleagent.json").write_text(config_text)

    def __call__(
        self, argv: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        sub = argv[2] if argv[:2] == MACHINE_CMD else ""
        if sub == "inspect":
            return self._inspect(argv)
        if sub == "list":
            names = [] if self.machine is None else [{"Name": "doubleagent*"}]
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(names))
        if sub == self.fail:
            raise subprocess.CalledProcessError(1, argv)
        return subprocess.CompletedProcess(argv, 0, stdout="")

    def _inspect(self, argv):
        if self.garbage is not None:
            return subprocess.CompletedProcess(argv, 0, stdout=self.garbage)
        if self.fail == "inspect":
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="boom")
        if self.machine is None:
            return subprocess.CompletedProcess(argv, 125, stdout="", stderr="not found")
        info = [
            {
                "ConfigDir": {"Path": str(self.config_dir)},
                "Name": "doubleagent",
                "State": self.machine,
            }
        ]
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(info))

    def machine_commands(self) -> list[str]:
        return [c[2] for c in self.calls if c[:2] == MACHINE_CMD]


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


def go(run, **kwargs) -> int:
    kwargs.setdefault("ask", lambda prompt: "sk-test")
    kwargs.setdefault("system", lambda: "Darwin")
    kwargs.setdefault("has_kvm", lambda: True)
    return setup.setup(run=run, **kwargs)


def test_no_podman_prints_the_install_command_and_fails(world, monkeypatch, capsys):
    monkeypatch.setattr(setup.shutil, "which", lambda name: None)
    assert go(FakeRun(world.data), system=lambda: "Darwin") == 1
    assert "brew install podman" in capsys.readouterr().out
    assert go(FakeRun(world.data), system=lambda: "Linux") == 1
    assert "sudo apt install podman" in capsys.readouterr().out


def test_creates_then_starts_the_dedicated_machine_sharing_one_folder(world):
    run = FakeRun(world.data, machine=None)
    assert go(run) == 0
    init = next(c for c in run.calls if c[2:3] == ["init"])
    assert init == [
        "podman",
        "machine",
        "init",
        "doubleagent",
        "--volume",
        f"{world.data}:{world.data}",
    ]
    assert run.machine_commands() == ["inspect", "list", "init", "start"]
    assert world.data.is_dir()


@pytest.mark.parametrize("state", ["stopped", "Stopped"])
def test_a_stopped_machine_is_started_not_recreated(world, state):
    run = FakeRun(world.data, machine=state)
    assert go(run) == 0
    assert run.machine_commands() == ["inspect", "start"]


@pytest.mark.parametrize("state", ["running", "Running"])
def test_a_running_machine_is_left_alone(world, state):
    run = FakeRun(world.data, machine=state)
    assert go(run) == 0
    assert run.machine_commands() == ["inspect"]


def test_a_machine_that_is_starting_asks_the_user_to_wait(world, capsys):
    run = FakeRun(world.data, machine="starting")
    assert go(run) == 1
    assert "Wait a moment" in capsys.readouterr().out
    assert run.machine_commands() == ["inspect"]


def test_an_inspect_failure_that_is_not_a_missing_machine_is_reported(world, capsys):
    run = FakeRun(world.data, fail="inspect")
    assert go(run) == 1
    assert "boom" in capsys.readouterr().out
    assert "init" not in run.machine_commands()


def test_a_failed_machine_creation_or_start_returns_1(world, capsys):
    assert go(FakeRun(world.data, machine=None, fail="init")) == 1
    assert "machine init" in capsys.readouterr().out
    assert go(FakeRun(world.data, machine="stopped", fail="start")) == 1
    assert "machine start" in capsys.readouterr().out


def test_an_existing_machine_must_share_only_the_data_folder(world, capsys):
    home = "/Users/someone"
    default_mounts = [(home, home), ("/private", "/private")]
    assert go(FakeRun(world.data, mounts=default_mounts)) == 1
    out = capsys.readouterr().out
    assert "shares other folders" in out and home in out
    assert "podman machine rm doubleagent" in out
    other = [("/elsewhere", "/elsewhere")]
    assert go(FakeRun(world.data, mounts=other)) == 1
    assert "shares other folders" in capsys.readouterr().out
    assert go(FakeRun(world.data, mounts=[])) == 1
    assert go(FakeRun(world.data)) == 0


def test_mounts_are_read_from_the_machine_config_file(world):
    run = FakeRun(world.data)
    assert "Mounts" not in json.dumps(json.loads(run(MACHINE_CMD + ["inspect"]).stdout))
    assert go(run) == 0


def test_the_config_file_is_named_after_our_machine_not_the_inspect_name(world):
    run = FakeRun(world.data)
    info = [
        {
            "ConfigDir": {"Path": str(run.config_dir)},
            "Name": "../elsewhere",
            "State": "running",
        }
    ]
    run.garbage = json.dumps(info)
    assert go(run) == 0


@pytest.mark.parametrize("suffix", ["/", "/other"])
def test_a_mount_that_is_not_exactly_the_data_folder_is_refused(world, capsys, suffix):
    data = str(world.data)
    mounts = (
        [(data, data + "/other")] if suffix == "/other" else [(data + "/", data + "/")]
    )
    assert go(FakeRun(world.data, mounts=mounts)) == 1
    assert "shares other folders" in capsys.readouterr().out


def test_default_home_mounts_in_the_config_file_are_refused(world, capsys):
    mounts = [
        ("/Users", "/Users"),
        ("/private", "/private"),
        ("/var/folders", "/var/folders"),
    ]
    assert go(FakeRun(world.data, mounts=mounts)) == 1
    out = capsys.readouterr().out
    assert "shares other folders" in out and "/Users" in out
    assert "podman machine rm doubleagent" in out


@pytest.mark.parametrize("config_text", ["{}", '{"Mounts": null}'])
def test_missing_or_null_mounts_are_refused(world, capsys, config_text):
    assert go(FakeRun(world.data, config_text=config_text)) == 1
    assert "shares other folders (none)" in capsys.readouterr().out


@pytest.mark.parametrize("config_text", ["not json", '{"Mounts": [{}]}'])
def test_unreadable_machine_config_is_a_plain_error(world, capsys, config_text):
    assert go(FakeRun(world.data, config_text=config_text)) == 1
    assert "podman machine inspect doubleagent" in capsys.readouterr().out


def test_a_missing_machine_config_file_is_a_plain_error(world, capsys):
    run = FakeRun(world.data)
    (run.config_dir / "doubleagent.json").unlink()
    assert go(run) == 1
    assert "podman machine inspect doubleagent" in capsys.readouterr().out


@pytest.mark.parametrize(
    "garbage",
    [
        "not json",
        "[]",
        "{}",
        '[{"State": 1, "Name": "doubleagent", "ConfigDir": {"Path": "/x"}}]',
        '[{"State": "stopped"}]',
    ],
)
def test_unreadable_podman_output_is_a_plain_message(world, capsys, garbage):
    assert go(FakeRun(world.data, garbage=garbage)) == 1
    assert "podman machine inspect doubleagent" in capsys.readouterr().out


def test_unreadable_machine_list_is_a_plain_message(world, capsys):
    class BadList(FakeRun):
        def __call__(self, argv, **kwargs):
            if argv[2:3] == ["list"]:
                return subprocess.CompletedProcess(argv, 0, stdout="oops")
            return super().__call__(argv, **kwargs)

    assert go(BadList(world.data, machine=None)) == 1
    assert "podman machine inspect doubleagent" in capsys.readouterr().out


def test_without_kvm_on_linux_says_what_to_do(world, capsys):
    run = FakeRun(world.data, machine=None)
    assert go(run, system=lambda: "Linux", has_kvm=lambda: False) == 1
    out = capsys.readouterr().out
    assert "KVM" in out and "CONTAINER_CONNECTION" in out and "container wall" in out
    assert run.calls == []


def test_the_rest_of_the_run_goes_through_the_machine(world):
    assert go(FakeRun(world.data)) == 0
    assert os.environ["CONTAINER_CONNECTION"] == "doubleagent"
    assert os.environ["DOUBLEAGENT_ARCH"] == "host"


def test_podman_not_rootless_through_the_machine_fails_plainly(
    world, monkeypatch, capsys
):
    def refuse() -> None:
        raise RuntimeError("This fixture requires rootless Podman")

    monkeypatch.setattr(setup.observed, "require_rootless_podman", refuse)
    assert go(FakeRun(world.data)) == 1
    assert "rootless" in capsys.readouterr().out


def test_a_failed_image_build_returns_1_and_saves_nothing(world, monkeypatch, capsys):
    def fail() -> None:
        raise subprocess.CalledProcessError(1, "podman")

    monkeypatch.setattr(podman, "build_images", fail)
    assert go(FakeRun(world.data)) == 1
    assert "image" in capsys.readouterr().out
    assert not world.config.exists()


def test_key_is_written_quoted_with_mode_600_in_a_700_folder(world):
    assert go(FakeRun(world.data)) == 0
    assert stat.S_IMODE(world.config.stat().st_mode) == 0o600
    assert stat.S_IMODE(world.config.parent.stat().st_mode) == 0o700
    lines = world.config.read_text().splitlines()
    assert 'OPENROUTER_API_KEY="sk-test"' in lines
    assert "DOUBLEAGENT_ARCH=host" in lines
    assert "CONTAINER_CONNECTION=doubleagent" in lines


def test_an_existing_loose_file_and_folder_are_tightened(world):
    world.config.parent.mkdir(parents=True, mode=0o755)
    world.config.parent.chmod(0o755)
    world.config.write_text("OTHER=1\n")
    world.config.chmod(0o644)
    assert go(FakeRun(world.data)) == 0
    assert stat.S_IMODE(world.config.stat().st_mode) == 0o600
    assert stat.S_IMODE(world.config.parent.stat().st_mode) == 0o700


def test_a_failed_write_leaves_no_temp_file(world, monkeypatch):
    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(setup.os, "replace", fail)
    with pytest.raises(OSError):
        go(FakeRun(world.data))
    assert list(world.config.parent.glob("*.tmp")) == []


def test_the_key_is_never_printed(world, capsys):
    assert go(FakeRun(world.data)) == 0
    captured = capsys.readouterr()
    assert "sk-test" not in captured.out + captured.err


def test_existing_key_is_kept_unless_replaced(world, capsys):
    world.config.parent.mkdir(parents=True)
    world.config.write_text("OPENROUTER_API_KEY=sk-old\n")

    def never(prompt: str) -> str:
        raise AssertionError("must not ask")

    assert go(FakeRun(world.data), ask=never) == 0
    assert "Keeping your saved OpenRouter key." in capsys.readouterr().out
    assert "sk-old" in world.config.read_text()
    assert go(FakeRun(world.data), replace_key=True) == 0
    assert 'OPENROUTER_API_KEY="sk-test"' in world.config.read_text()
    assert "sk-old" not in world.config.read_text()


def test_the_key_is_asked_before_any_machine_command(world):
    order = []
    run = FakeRun(world.data)

    def ask(prompt: str) -> str:
        order.append(len(run.calls))
        return "sk-test"

    assert go(run, ask=ask) == 0
    assert order == [0]


def test_progress_lines_are_flushed_before_the_key_prompt(world, monkeypatch):
    """With stdout not a terminal, unflushed lines would appear after the prompt."""
    flushed_lines = []
    printed = []

    class Stdout:
        def write(self, text):
            printed.append(text)

        def flush(self):
            flushed_lines.append(len(printed))

    monkeypatch.setattr("sys.stdout", Stdout())
    asked_after = []

    def ask(prompt: str) -> str:
        asked_after.append(len(printed))
        return "sk-test"

    go(FakeRun(world.data), ask=ask)
    assert flushed_lines
    assert max(n for n in flushed_lines if n <= asked_after[0]) == asked_after[0]


@pytest.mark.parametrize("bad", ["  ", 'a"b', "a b", "a\nb"])
def test_an_unusable_key_stops_before_any_machine_command(world, capsys, bad):
    run = FakeRun(world.data)
    assert go(run, ask=lambda prompt: bad) == 1
    assert "key" in capsys.readouterr().out
    assert run.calls == [] and not world.config.exists()


@pytest.mark.parametrize("error", [EOFError, KeyboardInterrupt])
def test_a_closed_or_interrupted_prompt_says_no_key_entered(world, capsys, error):
    def ask(prompt: str) -> str:
        raise error

    run = FakeRun(world.data)
    assert go(run, ask=ask) == 1
    assert "No key entered." in capsys.readouterr().out
    assert run.calls == []


@pytest.mark.parametrize(
    "stale",
    [
        "export OPENROUTER_API_KEY=old",
        "OPENROUTER_API_KEY = old",
        "  CONTAINER_CONNECTION = x",
    ],
)
def test_our_lines_are_replaced_however_they_are_spelled(world, stale):
    world.config.parent.mkdir(parents=True)
    world.config.write_text(f"# mine\nOTHER='a=b'\n{stale}\n")
    assert go(FakeRun(world.data), replace_key=True) == 0
    text = world.config.read_text()
    assert "old" not in text and " x" not in text
    assert "# mine" in text and "OTHER='a=b'" in text
    for name in ("OPENROUTER_API_KEY", "DOUBLEAGENT_ARCH", "CONTAINER_CONNECTION"):
        assert text.count(name) == 1


def test_rerunning_setup_does_not_duplicate_lines(world):
    assert go(FakeRun(world.data)) == 0
    first = world.config.read_text()
    assert go(FakeRun(world.data)) == 0
    assert world.config.read_text() == first


def test_the_test_check_prints_the_verdict(world, capsys):
    assert go(FakeRun(world.data)) == 0
    out = capsys.readouterr().out
    assert "Safe" in out and "ms" in out and "Next: add the Claude Code plugin" in out


def test_skip_test_does_not_check(world, monkeypatch):
    def boom(spec):
        raise AssertionError("must not check")

    monkeypatch.setattr(setup.hook, "check_package", boom)
    assert go(FakeRun(world.data), skip_test=True) == 0


def test_a_failing_test_check_returns_1_without_echoing_the_error(
    world, monkeypatch, capsys
):
    def boom(spec):
        raise RuntimeError("bad key sk-test-secret")

    monkeypatch.setattr(setup.hook, "check_package", boom)
    assert go(FakeRun(world.data)) == 1
    out = capsys.readouterr().out
    assert "RuntimeError" in out and "doubleagent setup" in out
    assert "sk-test-secret" not in out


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
    run = FakeRun(folder)

    def never(prompt: str) -> str:
        raise AssertionError("must not ask for the key first")

    assert go(run, ask=never) == 1
    out = capsys.readouterr().out
    assert "must hold only DoubleAgent data" in out and "DOUBLEAGENT_HOME" in out
    assert run.calls == []


def test_a_relative_or_symlinked_data_folder_is_refused(
    world, monkeypatch, tmp_path, capsys
):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    monkeypatch.chdir(tmp_path)
    for given in ("real", str(link)):
        monkeypatch.setenv("DOUBLEAGENT_HOME", given)
        run = FakeRun(real)
        assert go(run) == 1
        out = capsys.readouterr().out
        assert f"real, absolute folder {real}" in out
        assert run.calls == []


def test_the_setup_command_passes_its_flags(monkeypatch):
    seen = {}

    def fake_setup(**kwargs) -> int:
        seen.update(kwargs)
        return 0

    monkeypatch.setattr(setup, "setup", fake_setup)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["setup", "--skip-test", "--replace-key"])
    assert exit_info.value.code == 0
    assert seen == {"replace_key": True, "skip_test": True}


def test_every_command_but_setup_loads_the_user_config_first(monkeypatch):
    events = []
    monkeypatch.setattr(cli, "load_env_files", lambda: events.append("config"))
    monkeypatch.setattr(cli, "_cache_clear", lambda: events.append("command"))
    cli.main(["cache", "clear"])
    assert events == ["config", "command"]
    events.clear()
    monkeypatch.setattr(setup, "setup", lambda **kwargs: 0)
    with pytest.raises(SystemExit):
        cli.main(["setup"])
    assert events == []


def test_every_line_prints_in_order_through_a_pipe(world, monkeypatch):
    piped = io.TextIOWrapper(io.BytesIO())
    monkeypatch.setattr("sys.stdout", piped)
    assert go(FakeRun(world.data)) == 0
    assert piped.line_buffering


@pytest.mark.parametrize(
    "entries", [[], ["data", "runs", "tmp", "seccomp.json"], [".DS_Store"]]
)
def test_an_empty_or_doubleagent_data_folder_is_accepted(world, entries):
    world.data.mkdir()
    for name in entries:
        (world.data / name).mkdir()
    assert go(FakeRun(world.data)) == 0


def test_a_data_folder_holding_other_files_is_refused(world, capsys):
    world.data.mkdir()
    (world.data / "notes.txt").write_text("mine")
    run = FakeRun(world.data)
    assert go(run) == 1
    assert "must hold only DoubleAgent data" in capsys.readouterr().out
    assert run.calls == []
