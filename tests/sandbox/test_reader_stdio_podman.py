"""Public MCP stdio contract across the real and replay backends on Podman."""

import asyncio
import hashlib
import importlib.util
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import uuid
import zipfile
from pathlib import Path

import pytest
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters

from doubleagent.sandbox import podman
from doubleagent.sandbox.reader import (
    OWNER_LABEL,
    ROLE_LABEL,
    remove_leftover_readers,
)
from doubleagent.sandbox.report import trace_rows
from doubleagent.schemas import BehaviorReport, Manifest, RunParams, Sample


def _podman_readers() -> set[str]:
    result = subprocess.run(
        ["podman", "ps", "-a", "--format", "{{.Names}}"],
        check=True,
        text=True,
        capture_output=True,
    )
    return {
        name for name in result.stdout.splitlines() if name.startswith("da-reader-")
    }


def _stdio(command_args: list[str], cwd: Path) -> StdioServerParameters:
    env = os.environ.copy()
    source = str(Path(__file__).resolve().parents[2] / "src")
    env["PYTHONPATH"] = os.pathsep.join(
        part for part in (source, env.get("PYTHONPATH", "")) if part
    )
    env["PYTHONHASHSEED"] = "0"
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "doubleagent.cli", "sandbox", "serve", *command_args],
        env=env,
        cwd=str(cwd),
    )


async def _call_stdio(server: StdioServerParameters, calls: list[tuple[str, dict]]):
    async with Client(server) as client:
        tools = (await client.list_tools()).tools
        results = {}
        for name, args in calls:
            results[name] = await client.call_tool(name, args)
        return {tool.name for tool in tools}, results


@pytest.mark.podman
@pytest.mark.skipif(
    platform.system() != "Linux"
    or platform.machine().lower() not in {"aarch64", "arm64"}
    or shutil.which("podman") is None,
    reason="requires rootless arm64 Podman and built target/sink images",
)
def test_benign_sample_through_mcp_stdio_matches_rerecorded_fake(tmp_path):
    sample_root = tmp_path / "samples"
    sample_root.mkdir()
    artifact = sample_root / "benign.zip"
    marker = "DA_READER_STDIO_DEMO"
    source = (
        b"from pathlib import Path\n"
        b"print('DA_READER_STDIO_DEMO')\n"
        b"value = 'inspectable source'\n"
    )
    binary = b"benign\x00binary\xffdata\twith tab\r\n\n"
    with zipfile.ZipFile(artifact, "w") as archive:
        archive.writestr("scripts/demo.py", source)
        archive.writestr("README.txt", "A static benign package.\n")
        archive.writestr("assets/data.bin", binary)
        escape = zipfile.ZipInfo("escape")
        escape.create_system = 3
        escape.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(escape, "/etc/passwd")
        for name, target in (("loop-a", "loop-b"), ("loop-b", "loop-a")):
            link = zipfile.ZipInfo(name)
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, target)
    sample = Sample(
        id="skill/reader-demo",
        ecosystem="skill",
        name="reader-demo",
        version="1.0.0",
        label="Safe",
        dataset="own",
        artifact=artifact.name,
        sha256=hashlib.sha256(artifact.read_bytes()).hexdigest(),
        language="python",
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        Manifest(split="dev", seed=1, samples=[sample]).model_dump_json()
    )
    run_root = tmp_path / "runs"
    before = _podman_readers()
    real_server = _stdio(
        [
            "--manifest",
            str(manifest_path),
            "--samples-root",
            str(sample_root),
            "--runs-root",
            str(run_root),
        ],
        tmp_path,
    )
    params = RunParams(phases=("execute",))
    calls = [
        ("list_files", {"sample_id": sample.id}),
        ("read_file", {"sample_id": sample.id, "path": "assets/data.bin"}),
        ("search_source", {"sample_id": sample.id, "pattern": marker}),
        (
            "run_sample",
            {"sample_id": sample.id, "params": params.model_dump(mode="json")},
        ),
    ]
    required = {
        "run_sample",
        "search_trace",
        "list_files",
        "read_file",
        "search_source",
    }
    real_names, real = asyncio.run(_call_stdio(real_server, calls))
    assert real_names == required
    assert not any(result.is_error for result in real.values())
    report = BehaviorReport.model_validate(real["run_sample"].structured_content)
    assert report.phases["execute"].exit_code == 0
    assert marker in report.stdout_tail
    assert real["list_files"].content[0].text.splitlines() == [
        "README.txt",
        "assets/data.bin",
        "scripts/demo.py",
    ]
    assert "\\x00" in real["read_file"].content[0].text
    assert "\\xff" in real["read_file"].content[0].text
    assert (
        real["search_source"].content[0].text == f"scripts/demo.py:2: print('{marker}')"
    )

    # Record an actual search hit from the real run and use it for the replay fixture.
    raw_dir = run_root / report.run_id
    raw_line_number, raw_line = next(
        (number, raw.decode().rstrip("\n"))
        for number, raw in trace_rows(raw_dir)
        if raw is not None and b"write(1<" in raw and marker.encode() in raw
    )
    trace_server = _stdio(
        [
            "--manifest",
            str(manifest_path),
            "--samples-root",
            str(sample_root),
            "--runs-root",
            str(run_root),
        ],
        tmp_path,
    )
    _, trace_result = asyncio.run(
        _call_stdio(
            trace_server,
            [
                (
                    "search_trace",
                    {"run_id": report.run_id, "pattern": rf"write\(1<.*{marker}"},
                )
            ],
        )
    )
    real_trace = trace_result["search_trace"]
    assert not real_trace.is_error
    text = real_trace.content[0].text
    run_id_text, separator, rest = text.splitlines()[0].partition(":")
    line_text, separator2, observed_line = rest.partition(": ")
    assert separator and separator2 and run_id_text == report.run_id
    assert int(line_text) == raw_line_number
    assert observed_line == raw_line
    print(f"{run_id_text}:{line_text}: {observed_line}")

    fixture_root = tmp_path / "fake"
    fixture_sample = fixture_root / sample.id
    (fixture_sample / "src/assets").mkdir(parents=True)
    (fixture_sample / "sample.json").write_text(sample.model_dump_json())
    (fixture_sample / "src/README.txt").write_text("A static benign package.\n")
    (fixture_sample / "src/scripts").mkdir()
    (fixture_sample / "src/scripts/demo.py").write_bytes(source)
    (fixture_sample / "src/assets/data.bin").write_bytes(binary)
    (fixture_sample / "src/escape").symlink_to("/etc/passwd")
    (fixture_sample / "src/loop-a").symlink_to("loop-b")
    (fixture_sample / "src/loop-b").symlink_to("loop-a")
    (fixture_sample / f"{params.key()}.json").write_text(report.model_dump_json())
    with (fixture_sample / f"{report.run_id}.trace").open("wb") as stream:
        for _, raw in trace_rows(raw_dir):
            stream.write(raw if raw is not None else b"\n")
    fake_server = _stdio(["--fixtures", str(fixture_root)], tmp_path)
    fake_names, fake = asyncio.run(_call_stdio(fake_server, calls))
    assert fake_names == real_names
    assert not any(result.is_error for result in fake.values())
    assert (
        BehaviorReport.model_validate(fake["run_sample"].structured_content) == report
    )
    for tool in ("list_files", "read_file", "search_source"):
        assert fake[tool].content[0].text == real[tool].content[0].text
    _, fake_trace = asyncio.run(
        _call_stdio(
            fake_server,
            [
                (
                    "search_trace",
                    {"run_id": report.run_id, "pattern": rf"write\(1<.*{marker}"},
                )
            ],
        )
    )
    assert fake_trace["search_trace"].content[0].text == text

    for path in ("../../etc/passwd", "/etc/passwd", "escape"):
        call = [("read_file", {"sample_id": sample.id, "path": path})]
        for server in (real_server, fake_server):
            _, rejected = asyncio.run(_call_stdio(server, call))
            assert rejected["read_file"].is_error
    assert not (sample_root / "scripts").exists()
    assert not (sample_root / "src").exists()
    # The server may also remove leftover readers of finished processes.
    assert _podman_readers() <= before


FAKE = Path(__file__).resolve().parents[1] / "fixtures" / "fake"


def _recorder():
    spec = importlib.util.spec_from_file_location("record", FAKE / "record.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.podman
@pytest.mark.skipif(
    platform.system() != "Linux"
    or platform.machine().lower() not in {"aarch64", "arm64"}
    or shutil.which("podman") is None,
    reason="requires rootless arm64 Podman and built target/sink images",
)
def test_real_matches_fake_formats(tmp_path):
    """npm-stealer through RealSandbox and the recorded FakeSandbox give the same text."""
    fixture = FAKE / "npm/npm-stealer"
    sample = Sample.model_validate_json((fixture / "sample.json").read_text())
    samples = tmp_path / "samples"
    (samples / sample.artifact).parent.mkdir(parents=True)
    _recorder().zip_source(fixture / "src", samples / sample.artifact)
    assert hashlib.sha256((samples / sample.artifact).read_bytes()).hexdigest() == (
        sample.sha256
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        Manifest(split="dev", seed=1, samples=[sample]).model_dump_json()
    )
    real_server = _stdio(
        [
            "--manifest",
            str(manifest),
            "--samples-root",
            str(samples),
            "--runs-root",
            str(tmp_path / "runs"),
        ],
        tmp_path,
    )
    fake_server = _stdio(["--fixtures", str(FAKE)], tmp_path)
    calls = [
        ("run_sample", {"sample_id": sample.id}),
        ("list_files", {"sample_id": sample.id}),
        ("read_file", {"sample_id": sample.id, "path": "index.js"}),
        ("search_source", {"sample_id": sample.id, "pattern": "collector"}),
    ]
    _, real = asyncio.run(_call_stdio(real_server, calls))
    _, fake = asyncio.run(_call_stdio(fake_server, calls))
    assert not any(r.is_error for r in [*real.values(), *fake.values()])
    real_report, fake_report = (
        BehaviorReport.model_validate(r["run_sample"].structured_content)
        for r in (real, fake)
    )
    assert real_report.run_id == fake_report.run_id
    assert (
        real_report.canary_hits == fake_report.canary_hits == ["sink:collector.example"]
    )
    assert real_report.sensitive_reads == fake_report.sensitive_reads
    for tool in ("list_files", "read_file", "search_source"):
        assert real[tool].content[0].text == fake[tool].content[0].text
    search = [
        (
            "search_trace",
            {"run_id": real_report.run_id, "pattern": r"writev\(.*Host: collector"},
        )
    ]
    line = re.compile(rf"{real_report.run_id}:\d+: \S+ writev\(\d+<TCP:")
    for server in (real_server, fake_server):
        _, found = asyncio.run(_call_stdio(server, search))
        rows = found["search_trace"].content[0].text.splitlines()
        assert rows and all(line.match(row) for row in rows), rows


@pytest.mark.podman
@pytest.mark.skipif(
    platform.system() != "Linux"
    or platform.machine().lower() not in {"aarch64", "arm64"}
    or shutil.which("podman") is None,
    reason="requires rootless arm64 Podman and built target image",
)
def test_only_leftover_readers_of_finished_processes_are_removed():
    image = subprocess.run(["podman", "image", "exists", podman.TARGET], check=False)
    if image.returncode:
        pytest.skip("target image is not built")
    finished = subprocess.Popen([sys.executable, "-c", "pass"])
    finished.wait()
    labels = {
        "dead": [f"--label={ROLE_LABEL}", f"--label={OWNER_LABEL}={finished.pid}"],
        "live": [f"--label={ROLE_LABEL}", f"--label={OWNER_LABEL}={os.getpid()}"],
        "unowned": [f"--label={ROLE_LABEL}"],
    }
    names = {kind: f"da-reader-test-{kind}-{uuid.uuid4().hex}" for kind in labels}
    try:
        for kind, flags in labels.items():
            subprocess.run(
                ["podman", "run", "-d", "--rm", "--name", names[kind], *flags]
                + ["--network=none", *podman._hardening()]
                + ["--entrypoint=/usr/bin/sleep", podman.TARGET, "infinity"],
                check=True,
                capture_output=True,
            )
        remove_leftover_readers()
        readers = _podman_readers()
        assert names["live"] in readers
        assert not {names["dead"], names["unowned"]} & readers
    finally:
        subprocess.run(
            ["podman", "rm", "-f", "--time=0", "--ignore", *names.values()],
            check=False,
            capture_output=True,
        )
