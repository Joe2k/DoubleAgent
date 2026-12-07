"""Real Podman-backed implementation of the shared Sandbox protocol."""

import json
import logging
import re
import threading
from pathlib import Path
from typing import Literal

from doubleagent.sandbox import report, runner
from doubleagent.sandbox.base import MAX_READ_LINES, BadRequest, Sandbox, UnknownSample
from doubleagent.sandbox.reader import SourceReader, remove_leftover_readers
from doubleagent.schemas import BehaviorReport, RunParams, Sample

log = logging.getLogger(__name__)


class RealSandbox(Sandbox):
    def __init__(
        self,
        samples: dict[str, Sample],
        dependencies: Literal["full", "exact"] = "full",
    ):
        self.samples = samples
        self.dependencies = dependencies  # the box every run uses, whatever is asked
        self._runs: dict[str, Path] = {}
        self._readers: dict[str, SourceReader] = {}
        self._lock = threading.Lock()
        self._first_mcp_runs: dict[str, Path] = {}

    def _sample(self, sample_id: str) -> Sample:
        try:
            return self.samples[sample_id]
        except KeyError as exc:
            raise UnknownSample(f"unknown sample: {sample_id}") from exc

    def _reader(self, sample: Sample) -> SourceReader:
        with self._lock:
            reader = self._readers.get(sample.id)
            if reader is None:
                try:
                    artifact = runner.artifact_path(sample)
                except (ValueError, OSError) as exc:
                    raise BadRequest("sample artifact is unavailable") from exc
                if not self._readers:
                    try:
                        remove_leftover_readers()
                    except Exception:
                        log.warning("could not remove leftover readers", exc_info=True)
                reader = SourceReader(artifact, sample.zip_password)
                self._readers[sample.id] = reader
            return reader

    def run_sample(self, sample_id: str, params: RunParams) -> BehaviorReport:
        sample = self._sample(sample_id)
        params = params.model_copy(update={"dependencies": self.dependencies})
        try:
            raw = runner.run_in_sandbox(sample, params)
        except BadRequest:
            raise
        except (ValueError, OSError) as exc:
            raise BadRequest("sample could not be run") from exc
        self._runs[raw.run_id] = raw.dir
        if sample.ecosystem == "mcp" and (raw.dir / "mcp_tools.json").is_file():
            self._first_mcp_runs.setdefault(sample.id, raw.dir)
        return report.build(raw, sample)

    def search_trace(self, run_id: str, pattern: str) -> list[str]:
        if not re.fullmatch(r"[0-9a-f]{12}-[0-9a-f]{16}", run_id):
            raise BadRequest(f"unknown run_id: {run_id}")
        directory = self._runs.get(run_id)
        if directory is None:
            # A deterministic cached run may be searched in a new server process.
            directory = runner.RUNS / run_id
            if not any(
                s.sha256[:12] == run_id[:12] and runner._complete(directory, run_id, s)
                for s in self.samples.values()
            ):
                raise BadRequest(f"unknown run_id: {run_id}")
        return report.search_trace(directory, pattern)

    def list_files(self, sample_id: str) -> list[str]:
        sample = self._sample(sample_id)
        return self._reader(sample).list_files()

    def read_file(
        self, sample_id: str, path: str, start: int = 1, end: int = MAX_READ_LINES
    ) -> str:
        sample = self._sample(sample_id)
        return self._reader(sample).read_file(path, start, end)

    def search_source(self, sample_id: str, pattern: str) -> list[str]:
        sample = self._sample(sample_id)
        return self._reader(sample).search_source(pattern)

    def mcp_tool_list(self, sample_id: str) -> str:
        sample = self._sample(sample_id)
        if sample.ecosystem != "mcp":
            return ""
        directory = self._first_mcp_runs.get(sample_id)
        run_id = f"{sample.sha256[:12]}-{RunParams().key()}"
        if directory is None:
            directory = runner.RUNS / run_id
            if not runner._complete(directory, run_id, sample):
                return ""
        path = directory / "mcp_tools.json"
        try:
            if path.stat().st_size > 65536:
                return ""
            data = path.read_text(encoding="utf-8")
            return data if isinstance(json.loads(data), list) else ""
        except OSError, ValueError:
            return ""

    def close(self) -> None:
        for sample_id, reader in self._readers.items():
            try:
                reader.close()
            except Exception:
                log.exception("could not close the source reader for %s", sample_id)
        self._readers.clear()

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        self.close()
