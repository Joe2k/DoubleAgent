"""The isolated reader can inspect static sample source without running it."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from doubleagent.sandbox import podman, runner
from doubleagent.sandbox import reader as reader_module
from doubleagent.sandbox import real as real_module
from doubleagent.sandbox.base import BadRequest
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.sandbox.reader import SourceReader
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


def test_reader_errors_never_show_the_unpacked_path(tmp_path):
    """Agents read these errors, and the unpacked path holds DataDog's dated folder."""
    root = tmp_path / "2024-05-22-demo-v0.2" / "demo-0.2"
    root.mkdir(parents=True)
    (root / "safe.py").write_text("hello\n")
    (root / "loop").symlink_to("loop")
    for path in ("missing.py", "loop"):
        missing = invoke({"op": "read", "root": str(root), "path": path})
        assert missing.returncode == 2
        assert "2024" not in missing.stdout and "demo" not in missing.stdout, (
            missing.stdout
        )


def test_source_response_budget_preserves_exact_matches(tmp_path):
    short = "needle exact"
    long = "needle " + "é" * 32_768
    (tmp_path / "sample.txt").write_text(short + "\n" + (long + "\n") * 20)
    requests = [
        ({"op": "search", "pattern": "needle"}, "sample.txt:1: " + short),
        ({"op": "read", "path": "sample.txt"}, "1: " + short),
    ]
    for request, expected in requests:
        response = invoke({"root": str(tmp_path), **request})
        assert response.returncode == 0
        assert len(response.stdout.encode("utf-8")) <= 65_536
        body = json.loads(response.stdout)["ok"]
        rows = body.splitlines() if isinstance(body, str) else body
        assert rows[0] == expected
        assert rows[-1].startswith("[truncated:")


def test_driver_skips_files_over_size_limit_in_search(tmp_path):
    (tmp_path / "small.py").write_text("hello\n")
    with (tmp_path / "big.js").open("wb") as big:
        big.truncate(8 * 1024 * 1024 + 1)
    listed = invoke({"op": "list", "root": str(tmp_path)})
    assert json.loads(listed.stdout) == {"ok": ["big.js", "small.py"]}
    found = invoke({"op": "search", "root": str(tmp_path), "pattern": "hello"})
    assert found.returncode == 0, found.stdout
    rows = json.loads(found.stdout)["ok"]
    assert "small.py:1: hello" in rows
    assert any(row.startswith("[skipped: big.js") for row in rows)
    read = invoke({"op": "read", "root": str(tmp_path), "path": "big.js"})
    assert read.returncode == 2
    assert "exceeds" in json.loads(read.stdout)["error"]


def test_long_lines_are_cut_and_keep_their_start(tmp_path):
    start = "var payload='" + "x" * 2000
    (tmp_path / "min.js").write_text(start + "y" * 100_000 + "';\nok\n")
    read = invoke({"op": "read", "root": str(tmp_path), "path": "min.js"})
    assert read.returncode == 0, read.stdout
    assert len(read.stdout.encode("utf-8")) <= 65_536
    rows = json.loads(read.stdout)["ok"].splitlines()
    assert rows[0].startswith("1: " + start)
    assert "[cut:" in rows[0]
    assert rows[1] == "2: ok"
    for pattern in ("payload", "';$"):
        found = invoke({"op": "search", "root": str(tmp_path), "pattern": pattern})
        assert found.returncode == 0, found.stdout
        assert len(found.stdout.encode("utf-8")) <= 65_536
        [row] = json.loads(found.stdout)["ok"]
        assert row.startswith("min.js:1: " + start)
        assert "[cut:" in row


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


def test_fake_and_driver_show_long_lines_and_big_files_alike(tmp_path):
    src = tmp_path / "npm" / "x" / "src"
    src.mkdir(parents=True)
    (src.parent / "sample.json").write_text("{}")
    (src / "min.js").write_text("var payload='" + "x" * 9000 + "';\nhello\n")
    with (src / "big.js").open("wb") as big:
        big.truncate(8 * 1024 * 1024 + 1)
    fake = FakeSandbox(tmp_path)
    driver = invoke({"op": "read", "root": str(src), "path": "min.js"})
    assert fake.read_file("npm/x", "min.js") == json.loads(driver.stdout)["ok"]
    for pattern in ("payload", "';$", "hello"):
        driver = invoke({"op": "search", "root": str(src), "pattern": pattern})
        assert fake.search_source("npm/x", pattern) == json.loads(driver.stdout)["ok"]
    driver = invoke({"op": "read", "root": str(src), "path": "big.js"})
    with pytest.raises(BadRequest) as refused:
        fake.read_file("npm/x", "big.js")
    assert str(refused.value) == json.loads(driver.stdout)["error"]


def fake_tree(tmp_path: Path) -> tuple[FakeSandbox, Path]:
    src = tmp_path / "npm" / "x" / "src"
    src.mkdir(parents=True)
    (src.parent / "sample.json").write_text("{}")
    return FakeSandbox(tmp_path), src


def test_links_to_one_big_file_give_one_skipped_row(tmp_path):
    fake, src = fake_tree(tmp_path)
    with (src / "big.bin").open("wb") as big:
        big.truncate(8 * 1024 * 1024 + 1)
    for i in range(60):
        (src / f"link{i:02}.js").symlink_to("big.bin")
    (src / "match.py").write_text("hello\n")
    expected = ["[skipped: big.bin exceeds 8388608 bytes]", "match.py:1: hello"]
    driver = invoke({"op": "search", "root": str(src), "pattern": "hello"})
    assert json.loads(driver.stdout)["ok"] == expected
    assert fake.search_source("npm/x", "hello") == expected


def test_cut_does_not_split_an_escape(tmp_path):
    fake, src = fake_tree(tmp_path)
    (src / "min.js").write_bytes(b"a" * 4094 + b"\xffrest\n")
    expected = "1: " + "a" * 4094 + " [cut: line has 4102 chars]"
    driver = invoke({"op": "read", "root": str(src), "path": "min.js"})
    assert json.loads(driver.stdout)["ok"] == expected
    assert fake.read_file("npm/x", "min.js") == expected


def test_reader_container_is_labeled_and_removed_when_stopped(tmp_path, monkeypatch):
    artifact = tmp_path / "sample.zip"
    artifact.write_bytes(b"zip")
    commands = []

    def run(command, **_kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, '{"ok": ["a.py"]}', "")

    monkeypatch.setattr(reader_module, "require_rootless_podman", lambda: None)
    monkeypatch.setattr(reader_module.subprocess, "run", run)
    with SourceReader(artifact) as source:
        assert source.list_files() == ["a.py"]
    start = commands[0]
    assert start[:4] == ["podman", "run", "-d", "--rm"]
    assert "--label=doubleagent.role=reader" in start
    assert f"--label=doubleagent.owner_pid={os.getpid()}" in start
    hardening = podman._hardening()
    index = start.index(hardening[0])
    assert start[index : index + len(hardening)] == hardening
    assert commands[-1][:3] == ["podman", "rm", "-f"]


def test_leftover_readers_of_finished_processes_are_removed(monkeypatch):
    finished = subprocess.Popen([sys.executable, "-c", "pass"])
    finished.wait()
    listed = [
        {"Id": "mine", "Labels": {"doubleagent.owner_pid": str(os.getpid())}},
        {"Id": "dead", "Labels": {"doubleagent.owner_pid": str(finished.pid)}},
        {"Id": "unowned", "Labels": {"doubleagent.role": "reader"}},
    ]
    commands = []

    def run(command, **_kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, json.dumps(listed), "")

    monkeypatch.setattr(reader_module, "require_rootless_podman", lambda: None)
    monkeypatch.setattr(reader_module.subprocess, "run", run)
    reader_module.remove_leftover_readers()
    assert "label=doubleagent.role=reader" in commands[0]
    assert [c[-1] for c in commands[1:]] == ["dead", "unowned"]


def test_backend_close_keeps_going_when_one_reader_fails(tmp_path, monkeypatch, caplog):
    artifact = tmp_path / "sample.zip"
    artifact.write_bytes(b"zip")
    closed = []

    def close(reader):
        closed.append(reader)
        if len(closed) == 1:
            raise RuntimeError("could not remove source reader container")

    monkeypatch.setattr(SourceReader, "close", close)
    backend = RealSandbox({})
    readers = {"npm/a": SourceReader(artifact), "npm/b": SourceReader(artifact)}
    backend._readers.update(readers)
    backend.close()
    assert closed == list(readers.values())
    assert backend._readers == {}
    assert "npm/a" in caplog.text


def test_reader_is_created_when_leftover_cleanup_fails(tmp_path, monkeypatch, caplog):
    artifact = tmp_path / "sample.zip"
    artifact.write_bytes(b"zip")

    def fail():
        raise subprocess.TimeoutExpired(["podman", "ps"], 30)

    monkeypatch.setattr(real_module, "remove_leftover_readers", fail)
    monkeypatch.setattr(runner, "artifact_path", lambda _sample: artifact)
    sample = Sample(
        id="npm/x",
        ecosystem="npm",
        name="x",
        version="1",
        label="Safe",
        dataset="own",
        artifact="sample.zip",
        sha256="a" * 64,
        language="js",
    )
    backend = RealSandbox({sample.id: sample})
    assert isinstance(backend._reader(sample), SourceReader)
    assert "could not remove leftover readers" in caplog.text
