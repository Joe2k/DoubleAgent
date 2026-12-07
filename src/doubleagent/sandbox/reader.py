"""Read and search extracted source without ever importing or executing it."""

import json
import os
import subprocess
import threading
import uuid
from pathlib import Path

from doubleagent.sandbox import podman
from doubleagent.sandbox.base import MAX_PATTERN_CHARS, MAX_READ_LINES, BadRequest
from doubleagent.sandbox.observed import require_rootless_podman

ROLE_LABEL = "doubleagent.role=reader"
OWNER_LABEL = "doubleagent.owner_pid"


def _process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass  # alive, but owned by another user
    return True


def remove_leftover_readers() -> None:
    """Remove reader containers whose server process is gone.

    Readers of servers that are still running, in this or another process, are kept.
    """
    require_rootless_podman()
    listed = subprocess.run(
        ["podman", "ps", "-a", "--filter", f"label={ROLE_LABEL}", "--format", "json"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    for container in json.loads(listed.stdout) or []:
        owner = (container.get("Labels") or {}).get(OWNER_LABEL, "")
        if owner.isdigit() and int(owner) > 0 and _process_alive(int(owner)):
            continue
        subprocess.run(
            ["podman", "rm", "-f", "--time=0", "--ignore", container["Id"]],
            capture_output=True,
            timeout=30,
            check=False,
        )


class SourceReader:
    """Isolated source operations over a read-only artifact mount."""

    def __init__(self, artifact: Path, password: str | None = None):
        self.artifact = artifact.resolve(strict=True)
        self.password = password
        self.name = f"da-reader-{uuid.uuid4().hex}"
        self._started = False
        self._lock = threading.RLock()

    def _podman(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["podman", *args], capture_output=True, text=True, timeout=30, check=False
        )

    def _start(self) -> None:
        require_rootless_podman()
        command = [
            "run",
            "-d",
            "--rm",
            "--name",
            self.name,
            f"--label={ROLE_LABEL}",
            f"--label={OWNER_LABEL}={os.getpid()}",
            "--network=none",
            *podman._hardening(),
            "--entrypoint=/usr/bin/sleep",
            "-v",
            f"{self.artifact}:/input/artifact:ro,z",
            podman.TARGET,
            "infinity",
        ]
        self._started = True
        try:
            if self._podman(*command).returncode:
                raise BadRequest("source reader container failed to start")
            self._request({"op": "prepare", "password": self.password})
        except BaseException:
            self.close()
            raise

    def _request(self, request: dict) -> object:
        with self._lock:
            if not self._started:
                self._start()
            payload = json.dumps(request)
            try:
                result = subprocess.run(
                    [
                        "podman",
                        "exec",
                        "-i",
                        self.name,
                        "/opt/venv/bin/python",
                        "-I",
                        "/da/driver/read_source.py",
                    ],
                    input=payload,
                    text=True,
                    capture_output=True,
                    timeout=30,
                    check=False,
                )
            except subprocess.TimeoutExpired as e:
                raise BadRequest("source reader timed out") from e
            if result.returncode:
                try:
                    error = json.loads(result.stdout).get(
                        "error", "source reader failed"
                    )
                except json.JSONDecodeError, AttributeError:
                    error = "source reader failed"
                raise BadRequest(error)
            try:
                return json.loads(result.stdout)["ok"]
            except (json.JSONDecodeError, KeyError) as e:
                raise BadRequest("invalid source reader response") from e

    def list_files(self) -> list[str]:
        result = self._request({"op": "list"})
        if not isinstance(result, list) or any(not isinstance(x, str) for x in result):
            raise BadRequest("invalid source reader response")
        return result

    def read_file(self, path: str, start: int = 1, end: int = MAX_READ_LINES) -> str:
        result = self._request({"op": "read", "path": path, "start": start, "end": end})
        if not isinstance(result, str):
            raise BadRequest("invalid source reader response")
        return result

    def search_source(self, pattern: str) -> list[str]:
        if len(pattern) > MAX_PATTERN_CHARS:
            raise BadRequest(f"regex too long (max {MAX_PATTERN_CHARS} chars)")
        result = self._request({"op": "search", "pattern": pattern})
        if not isinstance(result, list) or any(not isinstance(x, str) for x in result):
            raise BadRequest("invalid source reader response")
        return result

    def close(self) -> None:
        with self._lock:
            if self._started:
                if self._podman(
                    "rm", "-f", "--time=0", "--ignore", self.name
                ).returncode:
                    raise RuntimeError("could not remove source reader container")
                self._started = False

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        self.close()
