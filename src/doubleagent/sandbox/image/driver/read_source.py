"""Bounded, non-executing source reader. Invoked inside the target with Python -I."""

import importlib.util
import json
import re
import sys
import time
from collections.abc import Iterator
from itertools import islice
from pathlib import Path

MAX_PATTERN_CHARS = 200
MAX_RESULTS = 50
MAX_LINES = 200
MAX_FILE_BYTES = 8 * 1024 * 1024
# Longest line shown. Even at 12 JSON bytes per char a cut line fits one response.
MAX_LINE_CHARS = 4096
MAX_RESPONSE_BYTES = 64 * 1024
_LIMIT_NOTICE = "[truncated: source response exceeds 65536 bytes]"
_CONTROLS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
SEARCH_SECONDS = 2.0
# Python 3.12 (the image) raises RuntimeError for a symlink loop; 3.13+ raises OSError.
_PATH_ERRORS = (OSError, ValueError, RuntimeError)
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


def raw_lines(path: Path) -> Iterator[bytes]:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("source file exceeds reader limit")
    with path.open("rb") as stream:
        yield from stream


def display(raw: bytes) -> str:
    line = (
        raw.removesuffix(b"\n")
        .removesuffix(b"\r")
        .decode("utf-8", errors="backslashreplace")
    )
    return _CONTROLS.sub(lambda match: f"\\x{ord(match[0]):02x}", line)


def cut(line: str) -> str:
    if len(line) <= MAX_LINE_CHARS:
        return line
    end = MAX_LINE_CHARS
    escape = line.rfind("\\x", end - 3, end + 1)  # don't split a \xNN escape
    if escape != -1:
        end = escape
    return f"{line[:end]} [cut: line has {len(line)} chars]"


def bounded_response(rows: Iterator[str]) -> list[str]:
    # Reserve the notice and JSON envelope. Each row uses at most two extra
    # bytes for a list separator or an escaped newline in a read response.
    remaining = MAX_RESPONSE_BYTES - len(json.dumps(_LIMIT_NOTICE)) - 32
    result = []
    for row in rows:
        if len(row) > remaining:
            result.append(_LIMIT_NOTICE)
            break
        size = len(json.dumps(row)) + 2
        if size > remaining:
            result.append(_LIMIT_NOTICE)
            break
        remaining -= size
        result.append(row)
    return result


def read(root: Path, rel: str, start: int, end: int) -> str:
    if start < 1 or end < start:
        raise ValueError("bad line range")
    path = safe_file(root, rel)
    stop = min(end, start + MAX_LINES - 1)

    def selected() -> Iterator[str]:
        total = 0
        for total, raw in enumerate(raw_lines(path), 1):
            if start <= total <= stop:
                yield f"{total}: {cut(display(raw))}"
        if start > max(total, 1):
            raise ValueError("start beyond EOF")
        if stop < total:
            yield f"[truncated: file has {total} lines]"

    return "\n".join(bounded_response(selected()))


def search(root: Path, pattern: str) -> list[str]:
    import regex

    if len(pattern) > MAX_PATTERN_CHARS:
        raise ValueError(f"regex too long (max {MAX_PATTERN_CHARS} chars)")
    try:
        rx = regex.compile(pattern)
    except regex.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
    deadline = time.monotonic() + SEARCH_SECONDS

    def matches() -> Iterator[str]:
        skipped = set()  # one row per real file, however many links point at it
        for label, path in source_files(root):
            if path.stat().st_size > MAX_FILE_BYTES:
                if path not in skipped:
                    skipped.add(path)
                    yield f"[skipped: {label} exceeds {MAX_FILE_BYTES} bytes]"
                continue
            for number, raw in enumerate(raw_lines(path), 1):
                line = display(raw)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError("pattern timed out")
                try:
                    match = rx.search(line, timeout=remaining)
                except TimeoutError as exc:
                    raise ValueError("pattern timed out") from exc
                if match:
                    yield f"{label}:{number}: {cut(line)}"

    return bounded_response(islice(matches(), MAX_RESULTS))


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
        # OSError and RuntimeError text can quote the unpacked path (DataDog's dated
        # folder); agents read this, so only the reason goes back.
        if isinstance(exc, OSError):
            message = exc.strerror or type(exc).__name__
        elif isinstance(exc, RuntimeError):
            message = type(exc).__name__
        else:
            message = str(exc)
        print(json.dumps({"error": message}))
        raise SystemExit(2)
