"""Exercise evidence and scratch limits with a bounded, benign child process."""

import io
import platform
import subprocess
import sys
import tarfile

import pytest

from doubleagent.sandbox import podman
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


def test_export_reads_the_whole_stream_before_closing(tmp_path, monkeypatch):
    """podman cp fails if we close its pipe before it has written its last bytes."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        info = tarfile.TarInfo("trace.1")
        info.size = 9216  # header + data + first end block fill one 10 KiB record
        archive.addfile(info, io.BytesIO(b"x" * info.size))
    data = buffer.getvalue()
    # podman writes the last end block late
    head, tail = data[:10240], data[10240:10752]
    writer = (
        "import sys, time\n"
        f"sys.stdout.buffer.write({head!r}); sys.stdout.flush(); time.sleep(0.3)\n"
        f"try:\n sys.stdout.buffer.write({tail!r}); sys.stdout.flush()\n"
        "except BrokenPipeError:\n sys.exit(1)\n"
    )
    real = subprocess.Popen
    monkeypatch.setattr(
        podman.subprocess,
        "Popen",
        lambda _argv, **kw: real([sys.executable, "-c", writer], **kw),
    )
    podman._export_output("da-work-x", tmp_path)
    assert (tmp_path / "trace.1").read_bytes() == b"x" * 9216
