import json
from pathlib import Path

import pytest

from doubleagent.eval import baselines
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.schemas import RunParams, Sample

FIXTURES = Path(__file__).parent.parent / "fixtures" / "fake"
REPORT = FakeSandbox(FIXTURES).run_sample("npm/npm-stealer", RunParams())


def sample(**fields) -> Sample:
    base = {
        "id": "npm/fmt-size",
        "ecosystem": "npm",
        "name": "fmt-size",
        "version": "1.0.3",
        "label": "Malicious",
        "dataset": "datadog",
        "artifact": "npm/fmt-size.zip",
        "sha256": "0" * 64,
        "language": "js",
        "zip_password": "infected",
    }
    return Sample.model_validate(base | fields)


def test_rules_only_is_malicious_only_on_canary_exfil():
    assert baselines.rules_only(REPORT, lambda r: ["canary_exfil"]) == "Malicious"
    assert baselines.rules_only(REPORT, lambda r: []) == "Safe"
    # A canary written to a file is recorded but is not exfiltration (rules.py).
    assert baselines.rules_only(REPORT, lambda r: ["canary_written_outside"]) == "Safe"


@pytest.mark.parametrize(
    ("fields", "ecosystem"),
    [
        ({}, "npm"),
        ({"ecosystem": "pypi", "language": "python"}, "pypi"),
        ({"ecosystem": "mcp", "language": "js"}, "npm"),
        ({"ecosystem": "skill", "language": "python"}, "pypi"),
    ],
)
def test_guarddog_ecosystem(fields, ecosystem):
    assert baselines.guarddog_ecosystem(sample(**fields)) == ecosystem


def test_guarddog_command_is_offline_and_read_only(tmp_path):
    artifact = tmp_path / "fmt-size.zip"
    command = baselines.guarddog_command(sample(), artifact)
    assert command[:3] == ["podman", "run", "--rm"]
    assert command[command.index("--network") + 1] == "none"
    assert "--read-only" in command and "--cap-drop" in command
    assert f"{artifact.resolve()}:/in/artifact.zip:ro" in command
    assert "ZIP_PASSWORD=infected" in command and "ECOSYSTEM=npm" in command
    assert "HOME=/tmp" in command  # semgrep needs a writable home
    assert command[-4:-1] == [baselines.GUARDDOG_IMAGE, "sh", "-c"]
    tarball = baselines.guarddog_command(sample(zip_password=None), tmp_path / "x.tgz")
    assert f"{(tmp_path / 'x.tgz').resolve()}:/in/artifact.tar:ro" in tarball
    assert not any(arg.startswith("ZIP_PASSWORD=") for arg in tarball)
    wheel = tmp_path / "x-1.0-py3-none-any.whl"
    wheel_command = baselines.guarddog_command(sample(zip_password=None), wheel)
    assert f"{wheel.resolve()}:/in/artifact.zip:ro" in wheel_command  # unzipped


def test_parse_guarddog():
    found = {
        "issues": 2,
        "errors": {},
        "results": {"npm-exfiltrate-sensitive-data": [{}]},
    }
    assert baselines.parse_guarddog(json.dumps(found)) == "Malicious"
    assert baselines.parse_guarddog(json.dumps({"issues": 0, "results": {}})) == "Safe"
    with pytest.raises(baselines.GuarddogError, match="not JSON"):
        baselines.parse_guarddog("Traceback (most recent call last):")
    with pytest.raises(baselines.GuarddogError, match="scan had errors"):
        baselines.parse_guarddog(
            json.dumps({"issues": 0, "errors": {"npm-silent-process": "semgrep"}})
        )
    for not_a_result in [{"results": {}}, [1], {"issues": "2"}]:
        with pytest.raises(baselines.GuarddogError, match="no issue count"):
            baselines.parse_guarddog(json.dumps(not_a_result))


def test_guarddog_runs_the_container_on_the_artifact(tmp_path):
    (tmp_path / "npm").mkdir()
    (tmp_path / "npm" / "fmt-size.zip").write_bytes(b"PK")
    commands: list[list[str]] = []

    def fake_podman(command: list[str]) -> str:
        commands.append(command)
        return json.dumps({"issues": 1, "results": {}})

    label = baselines.guarddog(
        sample(), samples_dir=tmp_path, run_container=fake_podman
    )
    assert label == "Malicious" and len(commands) == 1
    with pytest.raises(FileNotFoundError):
        baselines.guarddog(
            sample(artifact="npm/missing.zip"),
            samples_dir=tmp_path,
            run_container=fake_podman,
        )
