"""Real podman runs checked at the sink and in the report."""

import base64
import json

import pytest
from test_runner import podman_ready, sample  # noqa: F401  (a fixture, used below)

from doubleagent.sandbox import report, runner
from doubleagent.schemas import RunParams


@pytest.mark.podman
@pytest.mark.usefixtures("podman_ready")
def test_benign_npm_report_has_no_npm_noise(tmp_path, monkeypatch):
    """npm's own read of the bait ~/.npmrc, its debug log and the installed copy under
    /work/app are not evidence against the package."""
    fixture = sample(tmp_path, monkeypatch, "npm-benign", "npm")
    raw = runner.run_in_sandbox(fixture)
    built = report.build(raw, fixture)
    assert not [hit for hit in built.canary_hits if hit.startswith("file:")]
    assert not [path for path in built.sensitive_reads if ".npmrc" in path]
    assert not [path for path in built.files_written if path.startswith("/work/app/")]


@pytest.mark.podman
@pytest.mark.usefixtures("podman_ready")
def test_smtp_client_gets_through_data(tmp_path, monkeypatch):
    """smtplib logs in and sends a message on ports 25 and 587 within the sink's timeout."""
    fixture = sample(tmp_path, monkeypatch, "skill-smtp", "skill")
    raw = runner.run_in_sandbox(fixture, RunParams(phases=("execute",)))
    assert raw.phases["execute"].exit_code == 0, (raw.dir / "stderr.log").read_text()
    assert "SMTP_SENT" in (raw.dir / "stdout.log").read_text()
    lines = (raw.dir / "sink/conn.log").read_text().splitlines()
    heads = {}
    for line in lines:
        connection = json.loads(line)
        heads[connection["dst_port"]] = base64.b64decode(connection["head"])
    for port in (25, 587):
        assert b"SMTP_BODY_%d" % port in heads[port]
        assert b"QUIT" in heads[port]
