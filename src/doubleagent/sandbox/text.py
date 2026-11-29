r"""Text helpers every sandbox backend uses, so output formats match exactly.

Escaping, per output:
- Trace lines (`search_trace`): as strace printed them, then `read_lines` escaping.
- Source (`read_file`, `search_source`): `read_lines` (UTF-8 with backslashreplace, then
  control chars as `\xNN`).
- `NetworkEvent.payload_head` = `escape_head(payload)`, `BehaviorReport.stdout_tail` =
  `escape_tail(stdout)`: `escape_bytes` on the raw bytes, cut to PAYLOAD_HEAD_CHARS /
  STDOUT_TAIL_CHARS characters without splitting an escape sequence.
"""

import re
import time
from collections.abc import Iterable
from pathlib import Path

import regex

from doubleagent.sandbox import base
from doubleagent.sandbox.base import (
    MAX_PATTERN_CHARS,
    MAX_READ_LINES,
    MAX_SEARCH_RESULTS,
    STDOUT_TAIL_CHARS,
    BadRequest,
)
from doubleagent.schemas import PAYLOAD_HEAD_CHARS

_NAMED_ESCAPES = {0x5C: "\\\\", 0x0D: "\\r", 0x0A: "\\n", 0x09: "\\t"}
_BYTE_ESCAPES = [
    _NAMED_ESCAPES.get(c) or (chr(c) if 0x20 <= c < 0x7F else f"\\x{c:02x}")
    for c in range(256)
]
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def read_lines(path: Path) -> list[str]:
    r"""File as display lines: bad UTF-8 becomes `\xff`, control chars become `\x00`."""
    text = path.read_bytes().decode("utf-8", errors="backslashreplace")
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [
        _CONTROL_CHARS.sub(lambda m: f"\\x{ord(m[0]):02x}", ln.removesuffix("\r"))
        for ln in lines
    ]


def format_lines(lines: list[str], start: int, end: int) -> str:
    """`"<n>: <text>"` for lines start..end (1-indexed, inclusive, at most MAX_READ_LINES),
    then `[truncated: file has N lines]` if lines remain after `end`."""
    if start < 1 or end < start:
        raise BadRequest(f"bad line range [{start}, {end}]")
    if start > max(len(lines), 1):
        raise BadRequest(f"start beyond EOF ({len(lines)} lines)")
    end = min(end, start + MAX_READ_LINES - 1, len(lines))
    out = [f"{n}: {lines[n - 1]}" for n in range(start, end + 1)]
    if end < len(lines):
        out.append(f"[truncated: file has {len(lines)} lines]")
    return "\n".join(out)


def search_files(pattern: str, files: Iterable[tuple[str, Path]]) -> list[str]:
    """`"<label>:<n>: <text>"` for lines of each `(label, path)` matching `pattern`.

    At most MAX_SEARCH_RESULTS results. `BadRequest` if the pattern is longer than
    MAX_PATTERN_CHARS, invalid, or runs past SEARCH_TIMEOUT_SECONDS in total.
    """
    if len(pattern) > MAX_PATTERN_CHARS:
        raise BadRequest(f"regex too long (max {MAX_PATTERN_CHARS} chars)")
    try:
        rx = regex.compile(pattern)
    except regex.error as e:
        raise BadRequest(f"invalid regex: {e}") from e
    # Read through the module so tests can shrink the budget.
    deadline = time.monotonic() + base.SEARCH_TIMEOUT_SECONDS
    results: list[str] = []
    for label, path in files:
        for n, line in enumerate(read_lines(path), 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BadRequest("pattern timed out")
            try:
                found = rx.search(line, timeout=remaining)
            except TimeoutError as e:
                raise BadRequest("pattern timed out") from e
            if found:
                results.append(f"{label}:{n}: {line}")
                if len(results) == MAX_SEARCH_RESULTS:
                    return results
    return results


def safe_join(root: Path, rel: str) -> Path:
    """`root/rel` resolved; `BadRequest` if `rel` contains NUL, is absolute, uses `..` or
    leaves `root` through a symlink."""
    if "\0" in rel:
        raise BadRequest(f"NUL byte in path: {rel!r}")
    if Path(rel).is_absolute() or ".." in Path(rel).parts:
        raise BadRequest(f"path escape rejected: {rel!r}")
    p = (root / rel).resolve()
    if not p.is_relative_to(root.resolve()):
        raise BadRequest(f"path escape rejected: {rel!r}")
    return p


def escape_bytes(b: bytes) -> str:
    r"""Printable ASCII as-is; `\\`, `\r`, `\n`, `\t`; every other byte as `\xNN`."""
    return "".join(_escape_each(b))


def escape_head(b: bytes, n: int = PAYLOAD_HEAD_CHARS) -> str:
    """`escape_bytes(b)` cut to at most `n` chars, never splitting an escape sequence."""
    return "".join(_take_within(_escape_each(b), n))


def escape_tail(b: bytes, n: int = STDOUT_TAIL_CHARS) -> str:
    """Last at most `n` chars of `escape_bytes(b)`, never splitting an escape sequence."""
    return "".join(reversed(_take_within(reversed(_escape_each(b)), n)))


def _escape_each(b: bytes) -> list[str]:
    return [_BYTE_ESCAPES[c] for c in b]


def _take_within(pieces: Iterable[str], n: int) -> list[str]:
    """Leading pieces whose total length is at most `n`."""
    out, size = [], 0
    for piece in pieces:
        if size + len(piece) > n:
            break
        out.append(piece)
        size += len(piece)
    return out
