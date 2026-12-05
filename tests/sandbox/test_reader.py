"""The isolated reader can inspect static sample source without running it."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from doubleagent.sandbox import runner
from doubleagent.sandbox.base import BadRequest
from doubleagent.sandbox.real import RealSandbox
from doubleagent.schemas import RunParams, Sample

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


def test_driver_skips_symlink_loops(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "safe.py").write_text("hello\n")
    (root / "loop-a").symlink_to("loop-b")
    (root / "loop-b").symlink_to("loop-a")
    listed = invoke({"op": "list", "root": str(root)})
    assert json.loads(listed.stdout) == {"ok": ["safe.py"]}
    found = invoke({"op": "search", "root": str(root), "pattern": "hello"})
    assert found.returncode == 0, found.stderr


def test_driver_rejects_path_escape_and_bad_regex(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "safe.py").write_text("hello\n")
    escaped = invoke({"op": "read", "root": str(root), "path": "../outside"})
    assert escaped.returncode == 2
    if importlib.util.find_spec("regex"):
        regex = invoke({"op": "search", "root": str(root), "pattern": "("})
        assert regex.returncode == 2


def test_source_response_budget_preserves_exact_matches(tmp_path):
    short = "needle exact"
    long = "needle " + "é" * 32_768
    (tmp_path / "sample.txt").write_text(short + "\n" + long + "\n")
    requests = [
        ({"op": "search", "pattern": "needle"}, ["sample.txt:1: " + short]),
        ({"op": "read", "path": "sample.txt"}, ["1: " + short]),
    ]
    for request, expected in requests:
        response = invoke({"root": str(tmp_path), **request})
        assert response.returncode == 0
        assert len(response.stdout.encode("utf-8")) <= 65_536
        body = json.loads(response.stdout)["ok"]
        rows = body.splitlines() if isinstance(body, str) else body
        assert rows[:-1] == expected
        assert rows[-1].startswith("[truncated:")


def test_restarted_backend_checks_evidence_provenance(tmp_path, monkeypatch):
    sample = Sample(
        id="mcp/fixture",
        ecosystem="mcp",
        name="fixture",
        version="1",
        label="Safe",
        dataset="own",
        artifact="fixture.zip",
        sha256="a" * 64,
        language="python",
        mcp_command=["python", "server.py"],
    )
    run_id = f"{sample.sha256[:12]}-{RunParams().key()}"
    monkeypatch.setattr(runner, "RUNS", tmp_path)
    directory = tmp_path / run_id
    directory.mkdir()
    (directory / "complete.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "sample_key": runner._sample_key(sample),
                "params_key": runner._fingerprint({}),
            }
        )
    )
    (directory / "trace.execute.1").write_text("recorded trace\n")
    (directory / "mcp_tools.json").write_text('[{"name": "echo"}]')
    original = RealSandbox({sample.id: sample})
    assert original.search_trace(run_id, "trace") == [f"{run_id}:1: recorded trace"]
    assert json.loads(original.mcp_tool_list(sample.id)) == [{"name": "echo"}]
    changed = sample.model_copy(update={"mcp_command": ["python", "other.py"]})
    restarted = RealSandbox({changed.id: changed})
    with pytest.raises(BadRequest, match="unknown run_id"):
        restarted.search_trace(run_id, "trace")
    assert restarted.mcp_tool_list(sample.id) == ""
