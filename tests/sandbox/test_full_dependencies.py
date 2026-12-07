"""The default box installs a sample's full dependency tree, resolved before the run."""

import contextlib
import json

import pytest
from test_runner import podman_ready, sample  # noqa: F401  (a fixture, used below)

from doubleagent.sandbox import runner
from doubleagent.schemas import RunParams


@pytest.mark.podman
@pytest.mark.usefixtures("podman_ready")
@pytest.mark.parametrize(
    ("name", "ecosystem"), [("npm-ranges", "npm"), ("pypi-ranges", "pypi")]
)
def test_range_dependencies_install_offline_only_in_the_full_box(
    tmp_path, monkeypatch, name, ecosystem
):
    fixture = sample(tmp_path, monkeypatch, name, ecosystem)
    full = runner.run_in_sandbox(fixture, RunParams(phases=("install", "import")))
    errors = (full.dir / "stderr.log").read_text()
    assert full.phases["import"].exit_code == 0, errors
    assert "RANGES_OK" in (full.dir / "stdout.log").read_text()
    assert "resolution failed" not in errors

    exact = runner.run_in_sandbox(
        fixture, RunParams(phases=("install", "import"), dependencies="exact")
    )
    assert exact.phases["import"].exit_code != 0  # ranges can't be staged as pins
    assert "dependency staging failed" in (exact.dir / "stderr.log").read_text()


@pytest.mark.podman
@pytest.mark.usefixtures("podman_ready")
@pytest.mark.parametrize(
    ("output", "request_"),
    [
        # What a registry package could itself depend on: a tarball URL, a git repo.
        ("package-lock.json", {"dependencies": {"x": "https://example.com/x.tgz"}}),
        ("package-lock.json", {"dependencies": {"ini": "github:npm/ini"}}),
        (
            "package-lock.json",
            {"dependencies": {"y": "git+https://github.com/npm/ini"}},
        ),
        ("pip-report.json", ["x @ https://example.com/x-1.0-py3-none-any.whl"]),
    ],
)
def test_resolver_reaches_only_the_registries(tmp_path, output, request_):
    result = runner.podman.run_online(
        "localhost/doubleagent-target:latest",
        ["/opt/venv/bin/python", "-I", "/da/driver/resolve.py", output],
        out_dir=tmp_path,
        env={"DA_RESOLVE": json.dumps(request_)},
        timeout_s=120,
    )
    errors = (tmp_path / "stderr.log").read_text()
    assert result.exit_code != 0, errors
    assert not (tmp_path / output).exists()
    assert "404" not in errors  # the outside host never answered: nothing got there


@pytest.mark.podman
@pytest.mark.usefixtures("podman_ready")
def test_only_this_platforms_optional_binaries_are_staged(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch, "npm-platform", "npm")
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("install", "import")))
    errors = (raw.dir / "stderr.log").read_text()
    assert raw.phases["import"].exit_code == 0, errors
    assert "PLATFORM_OK" in (raw.dir / "stdout.log").read_text()
    (tree,) = runner.DEPS.glob("*-full")
    # esbuild itself and @esbuild/linux-arm64; not the other 20+ platforms.
    assert len(list(tree.glob("*.tgz"))) == 2


@pytest.mark.podman
@pytest.mark.usefixtures("podman_ready")
@pytest.mark.parametrize(
    ("name", "ecosystem", "dependency"),
    [
        ("npm-broken-import", "npm", b"node_modules/debug/"),
        ("pypi-broken-import", "pypi", b"site-packages/termcolor/"),
    ],
)
def test_a_package_that_fails_to_import_still_loads_its_dependencies(
    tmp_path, monkeypatch, name, ecosystem, dependency
):
    """A payload in a dependency runs at import; a broken package must not hide it."""
    fixture = sample(tmp_path, monkeypatch, name, ecosystem)
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("install", "import")))
    assert raw.phases["import"].exit_code != 0  # the package itself still failed
    traces = b"".join(t.read_bytes() for t in raw.dir.glob("trace.import.*"))
    assert dependency in traces, (raw.dir / "stderr.log").read_text()


def test_the_resolver_gets_no_bait(tmp_path, monkeypatch):
    """It is the one container with internet: a bait ~/.npmrc or canary env would send
    fake secrets to the real registries."""
    calls = []
    monkeypatch.setattr(
        runner.podman, "_execute", lambda *args, **kwargs: calls.append((args, kwargs))
    )
    monkeypatch.setattr(runner.podman, "_export_output", lambda *_: None)

    @contextlib.contextmanager
    def volume(*_):
        yield "da-work-x"

    monkeypatch.setattr(runner.podman, "scratch_volume", volume)
    runner.podman.run_online("img", ["x"], out_dir=tmp_path, env={}, timeout_s=1)
    [(args, kwargs)] = calls
    assert kwargs == {"canaries": False}
    assert args[3]["DA_NO_BAIT"] == "1"


@pytest.mark.podman
@pytest.mark.usefixtures("podman_ready")
def test_an_es_module_only_package_runs_at_import(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch, "npm-esm-only", "npm")
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("install", "import")))
    errors = (raw.dir / "stderr.log").read_text()
    assert raw.phases["import"].exit_code == 0, errors
    assert "ESM_OK" in (raw.dir / "stdout.log").read_text()


@pytest.mark.podman
@pytest.mark.usefixtures("podman_ready")
def test_a_source_package_with_a_non_setuptools_backend_installs(tmp_path, monkeypatch):
    fixture = sample(tmp_path, monkeypatch, "pypi-hatchling", "pypi")
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("install", "import")))
    errors = (raw.dir / "stderr.log").read_text()
    assert raw.phases["install"].exit_code == 0, errors
    assert "HATCH_OK" in (raw.dir / "stdout.log").read_text()
