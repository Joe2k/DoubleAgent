import hashlib
import platform
import subprocess
from pathlib import Path

import pytest

from doubleagent.sandbox.observed import (
    FIXTURE,
    IMAGE,
    files_written,
    require_rootless_podman,
    run_fixture,
)
from doubleagent.schemas import BehaviorReport, RunParams


def test_files_written_requires_positive_write():
    trace = """
openat(AT_FDCWD, "/tmp/open-only", O_WRONLY) = 3
write(3</tmp/failed>, "x", 1) = -1 ENOSPC (No space left on device)
write(3</tmp/empty>, "", 0) = 0
write(1<pipe:[8]>, "x", 1) = 1
write(3</tmp/good>, "abc", 3) = 2
write(3</tmp/good>, "c", 1) = 1
"""
    assert files_written(trace) == ["/tmp/good"]


@pytest.mark.podman
@pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() != "aarch64",
    reason="requires native arm64 Linux Podman",
)
def test_observed_fixture(tmp_path):
    require_rootless_podman()
    image_dir = Path(FIXTURE).parent / "smoke"
    subprocess.run(
        ["podman", "build", "--arch=arm64", "-t", IMAGE, str(image_dir)], check=True
    )
    report, trace = run_fixture(tmp_path)
    assert (
        BehaviorReport.model_validate_json((trace.parent / "report.json").read_bytes())
        == report
    )
    params = RunParams(phases=("execute",))
    assert (
        report.run_id
        == f"{hashlib.sha256(FIXTURE.read_bytes()).hexdigest()[:12]}-{params.key()}"
    )
    assert report.params == params
    assert set(report.phases) == {"execute"}
    assert report.phases["execute"].exit_code == 0
    assert not report.phases["execute"].timed_out
    assert report.files_written == ["/tmp/doubleagent-observed.txt"]
    assert report.files_written == files_written(trace.read_text())
