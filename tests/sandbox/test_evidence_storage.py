"""Exercise evidence and scratch limits with a bounded, benign child process."""

import platform

import pytest

from doubleagent.sandbox.podman import (
    TARGET,
    ensure_sink,
    run_container,
    scratch_volume,
)


@pytest.mark.podman
@pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() != "aarch64", reason="arm64 Lima"
)
def test_guard_and_volume_limits(tmp_path):
    code = """
import os
from pathlib import Path
for name in ('/out/trace.test', '/out/other'):
    try:
        Path(name).write_text('changed')
    except PermissionError:
        pass
    else:
        raise RuntimeError('sample could write raw evidence')
Path('/work/ok').write_text('allowed')
st = os.statvfs('/work')
assert st.f_frsize * st.f_blocks <= 4 * 1024**2
"""
    with ensure_sink() as sink, scratch_volume(4) as work:
        result = run_container(
            TARGET,
            ["strace", "-o", "/out/trace.test", "/da/guard", "python", "-c", code],
            out_dir=tmp_path,
            env={},
            timeout_s=15,
            sink=sink,
            work_volume=work,
        )
    assert result.exit_code == 0, (tmp_path / "stderr.log").read_text()
    assert "+++ exited with 0 +++" in (tmp_path / "trace.test").read_text()
    assert not (tmp_path / "other").exists()
