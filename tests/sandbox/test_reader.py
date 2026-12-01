"""The isolated reader can inspect static sample source without running it."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

DRIVER = (
    Path(__file__).parents[2] / "src/doubleagent/sandbox/image/driver/read_source.py"
)


def invoke(request: dict) -> subprocess.CompletedProcess:
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONHASHSEED": "0"}
    return subprocess.run(
        [sys.executable, "-I", str(DRIVER)],
        input=json.dumps(request),
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )


def test_reads_source_with_escaping_and_does_not_execute(tmp_path):
    marker = tmp_path / "executed"
    root = tmp_path / "source"
    root.mkdir()
    (root / "sample.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).touch()\nsecret = 'hello'\n"
    )
    read = invoke({"op": "read", "root": str(root), "path": "sample.py"})
    assert read.returncode == 0
    assert "secret = 'hello'" in json.loads(read.stdout)["ok"]
    assert not marker.exists()


def test_driver_reads_only_static_files(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "safe.py").write_bytes(b"value='hello'\ncontrol=\x01\xff\n")
    result = invoke({"op": "list", "root": str(root)})
    assert result.returncode == 0
    assert json.loads(result.stdout) == {"ok": ["safe.py"]}
    read = invoke({"op": "read", "root": str(root), "path": "safe.py"})
    assert read.returncode == 0
    assert "2: control=\\x01\\xff" in json.loads(read.stdout)["ok"]


def test_driver_rejects_path_escape_and_bad_regex(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "safe.py").write_text("hello\n")
    escaped = invoke({"op": "read", "root": str(root), "path": "../outside"})
    assert escaped.returncode == 2
    if importlib.util.find_spec("regex"):
        regex = invoke({"op": "search", "root": str(root), "pattern": "("})
        assert regex.returncode == 2
