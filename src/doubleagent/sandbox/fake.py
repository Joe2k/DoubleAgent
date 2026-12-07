"""Replay backend over hand-written fixtures. Never executes anything.

Fixture layout, one directory per sample id (ids contain a slash)::

    <fixtures_dir>/<ecosystem>/<name>/
        sample.json          a `Sample`; its fixed fake `sha256` makes the run ids
        <params.key()>.json  a `BehaviorReport`, run_id = <sha256[:12]>-<params.key()>
        <run_id>.trace       raw strace -ff -tt -yy lines for that run
        mcp_tools.json       MCP samples only: tools/list output of the first run
        src/                 the sample's unpacked source tree

Add a follow-up run by dropping in another `<key>.json` and its `<run_id>.trace`.

Report conventions S4 must match:
- `ProcessEvent.parent` is the parent process's argv[0] basename (e.g. "npm", "sh"), or
  None for a phase's root process.
- `phases` lists only phases that ran; MCP samples have install + execute (launch, then
  JSON-RPC), no import. `seconds` is the phase's trace span.
- `payload_head` / `stdout_tail` use `text.escape_head` / `text.escape_tail`.
- The real sandbox must place the artifact in the container under a neutral filename (not
  the sample id stem), or traces leak the label.

Package names inside fixtures are neutral (fmt-size, strpad, mail-relay-mcp) so content
does not reveal the label; only the mandated sample ids do.
"""

from pathlib import Path

from doubleagent.sandbox.base import (
    MAX_READ_LINES,
    MAX_SOURCE_FILE_BYTES,
    BadRequest,
    Sandbox,
    UnknownSample,
    refuse_sandbox_env,
)
from doubleagent.sandbox.text import format_lines, read_lines, safe_join, search_files
from doubleagent.schemas import BehaviorReport, RunParams


class FakeSandbox(Sandbox):
    def __init__(self, fixtures_dir: Path):
        self.root = Path(fixtures_dir).resolve()
        self._trace_paths: dict[str, Path] = {}
        for p in sorted(self.root.glob("*/*/*.trace")):
            if p.stem in self._trace_paths:
                raise ValueError(
                    f"duplicate run_id {p.stem}: {self._trace_paths[p.stem]} and {p}"
                )
            self._trace_paths[p.stem] = p

    def _sample_dir(self, sample_id: str) -> Path:
        d = safe_join(self.root, sample_id)
        if not (d / "sample.json").is_file():
            raise UnknownSample(f"unknown sample: {sample_id}")
        return d

    def _source_files(self, sample_id: str) -> list[tuple[str, Path]]:
        src = self._sample_dir(sample_id) / "src"
        out = []
        for p in sorted(src.rglob("*")):
            rel = p.relative_to(src).as_posix()
            try:
                real = safe_join(src, rel)
            except BadRequest:
                continue  # symlink pointing outside src/
            if real.is_file():
                out.append((rel, real))
        return out

    def run_sample(self, sample_id: str, params: RunParams) -> BehaviorReport:
        sample_dir = self._sample_dir(sample_id)
        refuse_sandbox_env(params)
        path = sample_dir / f"{params.key()}.json"
        if not path.is_file():
            raise BadRequest(
                f"no recorded run for {sample_id} with params key {params.key()}"
            )
        return BehaviorReport.model_validate_json(path.read_text())

    def search_trace(self, run_id: str, pattern: str) -> list[str]:
        if run_id not in self._trace_paths:
            raise BadRequest(f"unknown run_id: {run_id}")
        return search_files(pattern, [(run_id, self._trace_paths[run_id])])

    def list_files(self, sample_id: str) -> list[str]:
        return [rel for rel, _ in self._source_files(sample_id)]

    def read_file(
        self, sample_id: str, path: str, start: int = 1, end: int = MAX_READ_LINES
    ) -> str:
        p = safe_join(self._sample_dir(sample_id) / "src", path)
        if not p.is_file():
            raise BadRequest(f"no such file: {path}")
        if p.stat().st_size > MAX_SOURCE_FILE_BYTES:
            raise BadRequest("source file exceeds reader limit")
        return format_lines(read_lines(p), start, end)

    def search_source(self, sample_id: str, pattern: str) -> list[str]:
        return search_files(pattern, self._source_files(sample_id), source=True)

    def mcp_tool_list(self, sample_id: str) -> str:
        p = self._sample_dir(sample_id) / "mcp_tools.json"
        return p.read_text() if p.is_file() else ""
