"""Bounded, non-executing source reader. Invoked inside the target with Python -I."""

import importlib.util
import json
import sys
import time
from pathlib import Path

MAX_PATTERN_CHARS = 200
MAX_RESULTS = 50
MAX_LINES = 200
MAX_FILE_BYTES = 8 * 1024 * 1024
SEARCH_SECONDS = 2.0
_PATH_ERRORS = (OSError, ValueError)
_REQUEST_ERRORS = (KeyError, OSError, ValueError, TypeError, RuntimeError)


def safe_file(root: Path, rel: str) -> Path:
    if "\0" in rel:
        raise ValueError("NUL byte in path")
    candidate = Path(rel)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError("path escape rejected")
    root = root.resolve(strict=True)
    path = (root / candidate).resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("no such file")
    return path


def source_files(root: Path) -> list[tuple[str, Path]]:
    root = root.resolve(strict=True)
    result = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        try:
            resolved = safe_file(root, rel)
        except _PATH_ERRORS:
            continue
        result.append((rel, resolved))
    return result


def lines(path: Path) -> list[str]:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("source file exceeds reader limit")
    with path.open("rb") as stream:
        return [
            "".join(
                c
                if c == "\t" or ord(c) >= 0x20 and ord(c) != 0x7F
                else f"\\x{ord(c):02x}"
                for c in raw.removesuffix(b"\n")
                .removesuffix(b"\r")
                .decode("utf-8", errors="backslashreplace")
            )
            for raw in stream
        ]


def read(root: Path, rel: str, start: int, end: int) -> str:
    if start < 1 or end < start:
        raise ValueError("bad line range")
    rows = lines(safe_file(root, rel))
    if start > max(len(rows), 1):
        raise ValueError("start beyond EOF")
    stop = min(end, start + MAX_LINES - 1, len(rows))
    output = [f"{n}: {rows[n - 1]}" for n in range(start, stop + 1)]
    if stop < len(rows):
        output.append(f"[truncated: file has {len(rows)} lines]")
    return "\n".join(output)


def search(root: Path, pattern: str) -> list[str]:
    import regex

    if len(pattern) > MAX_PATTERN_CHARS:
        raise ValueError(f"regex too long (max {MAX_PATTERN_CHARS} chars)")
    try:
        rx = regex.compile(pattern)
    except regex.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
    deadline = time.monotonic() + SEARCH_SECONDS
    found = []
    for label, path in source_files(root):
        for number, line in enumerate(lines(path), 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError("pattern timed out")
            try:
                match = rx.search(line, timeout=remaining)
            except TimeoutError as exc:
                raise ValueError("pattern timed out") from exc
            if match:
                found.append(f"{label}:{number}: {line}")
                if len(found) >= MAX_RESULTS:
                    return found
    return found


def handle(request: dict) -> object:
    if request["op"] == "prepare":
        # Load only the fixed, trusted unpacker by absolute path. Isolated mode keeps
        # unpacked sample modules off sys.path and no sample code is ever imported.
        loader_spec = importlib.util.spec_from_file_location(
            "da_archive", "/da/driver/archive.py"
        )
        if loader_spec is None or loader_spec.loader is None:
            raise ValueError("archive reader unavailable")
        archive = importlib.util.module_from_spec(loader_spec)
        loader_spec.loader.exec_module(archive)
        source = archive.prepare(
            Path("/input/artifact"), Path("/tmp/da-source"), request.get("password")
        )
        Path("/tmp/da-source-root").write_text(str(source))
        return True
    root = (
        Path(request["root"])
        if "root" in request
        else Path(Path("/tmp/da-source-root").read_text())
    )
    op = request["op"]
    if op == "list":
        return [name for name, _ in source_files(root)]
    if op == "read":
        return read(
            root,
            request["path"],
            int(request.get("start", 1)),
            int(request.get("end", MAX_LINES)),
        )
    if op == "search":
        return search(root, request["pattern"])
    raise ValueError("unknown source reader operation")


if __name__ == "__main__":
    try:
        print(json.dumps({"ok": handle(json.load(sys.stdin))}))
    except _REQUEST_ERRORS as exc:
        print(json.dumps({"error": str(exc)}))
        raise SystemExit(2)
