import platform

import pytest

from doubleagent.sandbox import arch as sandbox_arch
from doubleagent.sandbox import staging


def _host_is(monkeypatch: pytest.MonkeyPatch, machine: str) -> None:
    monkeypatch.setenv("DOUBLEAGENT_ARCH", "host")
    monkeypatch.setattr(platform, "machine", lambda: machine)


def test_eval_default_is_arm64(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DOUBLEAGENT_ARCH", raising=False)
    assert sandbox_arch.arch() == "arm64"


def test_arm64_can_be_asked_for_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOUBLEAGENT_ARCH", "arm64")
    assert sandbox_arch.arch() == "arm64"


@pytest.mark.parametrize(
    ("machine", "expected"),
    [("x86_64", "amd64"), ("AMD64", "amd64"), ("arm64", "arm64"), ("aarch64", "arm64")],
)
def test_host_follows_the_machine(
    monkeypatch: pytest.MonkeyPatch, machine: str, expected: str
) -> None:
    _host_is(monkeypatch, machine)
    assert sandbox_arch.arch() == expected


def test_unknown_arch_names_the_allowed_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOUBLEAGENT_ARCH", "riscv")
    with pytest.raises(ValueError, match="arm64.*host"):
        sandbox_arch.arch()


def test_unsupported_host_chip_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _host_is(monkeypatch, "riscv64")
    with pytest.raises(ValueError, match="found riscv64"):
        sandbox_arch.arch()


def test_npm_lockfile_filter_follows_the_arch(monkeypatch: pytest.MonkeyPatch) -> None:
    _host_is(monkeypatch, "x86_64")
    assert staging._runs_here({"cpu": ["x64"]}) is True
    assert staging._runs_here({"cpu": ["arm64"]}) is False


def test_npm_lockfile_filter_is_arm64_in_the_eval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("DOUBLEAGENT_ARCH", raising=False)
    assert staging._runs_here({"cpu": ["arm64"]}) is True
    assert staging._runs_here({"cpu": ["x64"]}) is False


def test_each_arch_has_an_npm_and_a_pip_name() -> None:
    assert sandbox_arch.NPM_CPU == {"arm64": "arm64", "amd64": "x64"}
    assert sandbox_arch.PIP_PLATFORM == {"arm64": "aarch64", "amd64": "x86_64"}
