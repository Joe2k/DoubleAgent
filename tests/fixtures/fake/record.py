"""Re-record the fake fixtures from real sandbox runs of their own src/ trees.

usage (in Lima, repo root, images built):
    PYTHONHASHSEED=0 uv run python tests/fixtures/fake/record.py

For each sample it zips src/ reproducibly, points sample.json at that zip, runs the
recorded params through the real runner, and rewrites <key>.json (the report),
<run_id>.trace (all trace files in report line order) and mcp_tools.json.
"""

import hashlib
import json
import shutil
import tempfile
import zipfile
from pathlib import Path

from doubleagent.sandbox import report, runner
from doubleagent.schemas import McpToolCall, RunParams, Sample

FAKE = Path(__file__).resolve().parent
SEND = RunParams(
    mcp_call=McpToolCall(name="send_email", args={"to": "a@b.c", "body": "hi"})
)
RUNS = {
    "npm/npm-stealer": [RunParams()],
    "npm/npm-benign": [RunParams()],
    "mcp/mcp-bcc": [RunParams(), SEND],
}


def zip_source(src: Path, dest: Path) -> None:
    # Stored, not deflated: deflate output depends on the zlib build, so the digest in
    # sample.json would change from one machine to the next.
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_STORED) as archive:
        for path in sorted(src.rglob("*")):
            if path.is_file():
                info = zipfile.ZipInfo(
                    path.relative_to(src).as_posix(), (2026, 1, 1, 0, 0, 0)
                )
                info.external_attr = (
                    0o755 if path.stat().st_mode & 0o100 else 0o644
                ) << 16
                archive.writestr(info, path.read_bytes(), zipfile.ZIP_STORED)


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        runner.SAMPLES = Path(tmp)
        runner.RUNS = Path(tmp) / "runs"
        for sample_id, runs in RUNS.items():
            folder = FAKE / sample_id
            artifact = f"{sample_id}.zip"
            (Path(tmp) / artifact).parent.mkdir(parents=True, exist_ok=True)
            zip_source(folder / "src", Path(tmp) / artifact)
            digest = hashlib.sha256((Path(tmp) / artifact).read_bytes()).hexdigest()
            meta = json.loads((folder / "sample.json").read_text())
            sample = Sample.model_validate(
                meta | {"artifact": artifact, "sha256": digest}
            )
            for old in [*folder.glob("*.json"), *folder.glob("*.trace")]:
                old.unlink()
            (folder / "sample.json").write_text(
                json.dumps(
                    sample.model_dump(mode="json", exclude_defaults=True), indent=2
                )
                + "\n"
            )
            for params in runs:
                raw = runner.run_in_sandbox(sample, params)
                built = report.build(raw, sample)
                (folder / f"{params.key()}.json").write_text(
                    built.model_dump_json(indent=2) + "\n"
                )
                with (folder / f"{raw.run_id}.trace").open("wb") as trace:
                    for _, line in report.trace_rows(raw.dir):
                        trace.write(line if line is not None else b"\n")
                tools = raw.dir / "mcp_tools.json"
                if sample.ecosystem == "mcp" and params == RunParams():
                    shutil.copyfile(tools, folder / "mcp_tools.json")
                print(
                    sample_id,
                    raw.run_id,
                    {k: v.exit_code for k, v in raw.phases.items()},
                )


if __name__ == "__main__":
    main()
