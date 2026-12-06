"""Build compact behavior reports from recorded sandbox output."""

from __future__ import annotations

import ast
import base64
import json
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

import regex

from doubleagent.sandbox import text
from doubleagent.sandbox.base import MAX_PATTERN_CHARS, MAX_SEARCH_RESULTS, BadRequest
from doubleagent.sandbox.canaries import CANARIES, CANARY_FILES, find_canaries
from doubleagent.schemas import (
    BehaviorReport,
    NetworkEvent,
    ProcessEvent,
    Sample,
)

if TYPE_CHECKING:
    from doubleagent.sandbox.runner import RawRun

_EXEC = re.compile(r'^execve\("(?:[^"\\]|\\.)*", \[(.*)\) = 0(?:\s|$)')
# One strace-quoted argv element: the string, strace's "..." cut mark, then the separator.
_ARG = re.compile(r'"((?:[^"\\]|\\.)*)"(\.\.\.)?(, |\])')
_READ = re.compile(r"^(?:read|pread64|readv)\(\d+<(/[^<>]*)>.*\) = [1-9]\d*(?:\s|$)")
_WRITE = re.compile(
    r"^(?:write|pwrite64|writev)\(\d+<(/[^<>]*)>, (.*)\) = ([1-9]\d*)(?:\s|$)"
)
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_SENSITIVE = (
    "/home/dev/.ssh",
    "/home/dev/.aws",
    "/home/dev/.config",
    "/etc/shadow",
    "/proc/self/environ",
)
_PACKAGE_ROOTS = ("/tmp/sample/", "/work/sample/")
_NOISY_WRITES = (
    "/tmp/",
    "/out/",
    "/dev/",
    "/home/dev/.cache/pip/",
    "/home/dev/.npm/",
    "/work/npm-cache/",
    "/work/venv/",
    "/work/app/",  # the project npm installs the sample into
    "/work/root.txt",  # da-run's package-root pointer
)
# npm reads its own config on every run; that read is not the package's.
_OWN_READS = {("npm", "/home/dev/.npmrc")}
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_CONNECT = re.compile(r"sin_port=htons\((\d+)\).*?inet_addr\(\"([^\"]+)\"\)")
_TIMESTAMP = re.compile(r"^\d\d:\d\d:\d\d\.\d+\s+")
_SPAWN = re.compile(r"^(?:clone|clone3|fork|vfork)\(.*\) = (\d+)(?:\s|$)")
_MAX_LINE_BYTES = 64 * 1024
_MAX_SINK_RECORD_BYTES = 96 * 1024
_MAX_SINK_DECODED_BYTES = 64 * 1024
_REPORT_MAX_BYTES = 5_000
_CANARIES_FOLDED = tuple(marker.casefold() for marker in CANARIES)


def _trace_files(root: Path) -> list[Path]:
    phase_order = {"install": 0, "import": 1, "execute": 2}

    def order(path: Path) -> tuple[int, int, str]:
        parts = path.name.split(".")
        phase = parts[1] if len(parts) > 1 else ""
        pid = _pid(path)
        return (phase_order.get(phase, 3), pid if pid is not None else -1, path.name)

    return sorted(
        (
            p
            for p in root.iterdir()
            if p.is_file()
            and not p.is_symlink()
            and (p.name == "trace" or p.name.startswith("trace."))
        ),
        key=order,
    )


def _log_files(root: Path, name: str) -> list[Path]:
    return sorted(p for p in root.glob(name) if p.is_file())


def _pid(path: Path) -> int | None:
    match = re.search(r"\.(\d+)$", path.name)
    return int(match.group(1)) if match else None


def _syscall(line: str) -> str:
    return _TIMESTAMP.sub("", line, count=1)


def _iter_lines(
    stream: BinaryIO, max_line_bytes: int = _MAX_LINE_BYTES
) -> Iterator[bytes | None]:
    """Yield bounded lines, draining oversized records without retaining them."""
    while chunk := stream.readline(max_line_bytes + 1):
        if len(chunk) <= max_line_bytes:
            yield chunk
            continue
        while chunk and not chunk.endswith(b"\n"):
            chunk = stream.readline(max_line_bytes + 1)
        yield None


def _display_line(raw_line: bytes) -> str:
    line = raw_line.removesuffix(b"\n").removesuffix(b"\r")
    return _CONTROL.sub(
        lambda m: f"\\x{ord(m[0]):02x}", line.decode("utf-8", errors="backslashreplace")
    )


def _unquote(quoted: str) -> str | None:
    """strace's C-style string escapes (\\n, \\", \\xNN, octal) back to text."""
    try:
        raw = ast.literal_eval(f'b"{quoted}"')
    except SyntaxError, ValueError:
        return None
    return _CONTROL.sub(
        lambda m: f"\\x{ord(m[0]):02x}", raw.decode("utf-8", errors="backslashreplace")
    )


def _argv(listing: str) -> tuple[list[str], bool]:
    """Parse strace's execve argv listing; also report whether anything was cut.

    strace cuts long strings (`"abc"...`) and long arrays (`, ...]`); a cut string keeps
    its visible part with a trailing "...". Anything unparseable ends the list as cut.
    """
    if listing.startswith("]"):
        return [], False
    argv: list[str] = []
    cut, pos = False, 0
    while match := _ARG.match(listing, pos):
        arg = _unquote(match[1])
        if arg is None:
            return argv, True
        argv.append(arg + ("..." if match[2] else ""))
        cut |= bool(match[2])
        pos = match.end()
        if match[3] == "]":
            return argv, cut
    return argv, True


def _dns_hit(domain: str) -> bool:
    """A canary anywhere in the name, also when split across labels."""
    joined = domain.replace(".", "")
    folded = joined.casefold()
    return any(m in folded for m in _CANARIES_FOLDED) or bool(find_canaries(joined))


def _written_payload(args: str, size: int) -> str:
    """Decode the visible write buffer and inspect only bytes actually written."""
    values = []
    for quoted in _QUOTED.finditer(args):
        try:
            values.append(ast.literal_eval("b" + quoted[0]))
        except SyntaxError, ValueError:
            break
        if sum(map(len, values)) >= size or args[quoted.end() :].startswith("..."):
            break
    return b"".join(values)[:size].decode("latin1")


def trace_rows(root: Path) -> Iterator[tuple[int, bytes | None]]:
    """Flatten phase and PID ordered traces into one stable line namespace."""
    number = 0
    for path in _trace_files(root):
        with path.open("rb") as stream:
            for raw in _iter_lines(stream):
                number += 1
                yield number, raw


def _add_bounded(values: set[str], value: str, limit: int) -> bool:
    """Add to a set with a hard memory bound; return whether it was dropped."""
    if value in values:
        return False
    if len(values) >= limit:
        return True
    values.add(value)
    return False


def _add_canary_hit(values: set[str], value: str) -> bool:
    """Keep at least one sink/DNS hit even when file-hit noise fills the list."""
    if value in values:
        return False
    if len(values) < 24:
        values.add(value)
        return False
    is_file = value.startswith("file:")
    same = [hit for hit in values if hit.startswith("file:") == is_file]
    if not same:
        values.remove(max(values))
        values.add(value)
    return True


def _phase(path: Path) -> str:
    return path.name.split(".")[1] if path.name.count(".") >= 2 else ""


def _parent_pids(traces: list[Path]) -> dict[tuple[str, int], int]:
    """Resolve strace's child pid results independently of file sort order."""
    parents: dict[tuple[str, int], int] = {}
    for path in traces:
        pid = _pid(path)
        if pid is None:
            continue
        try:
            with path.open("rb") as stream:
                for raw_line in _iter_lines(stream):
                    if raw_line is None:
                        continue
                    line = _syscall(
                        raw_line.decode("utf-8", errors="ignore").rstrip("\r\n")
                    )
                    if (spawn := _SPAWN.search(line)) and len(parents) < 256:
                        parents[(_phase(path), int(spawn.group(1)))] = pid
        except OSError:
            continue
    return parents


def build(raw: RawRun, sample: Sample) -> BehaviorReport:
    """Parse raw trace/sink files with bounded report collections."""
    root = Path(raw.dir)
    process_argv: list[tuple[str, int | None, list[str]]] = []
    process_names: dict[tuple[str, int], str] = {}
    sensitive: set[str] = set()
    written: set[str] = set()
    hits: set[str] = set()
    network: list[NetworkEvent] = []
    seen_network: set[tuple] = set()
    canary_network: list[NetworkEvent] = []

    def add_network(event: NetworkEvent) -> None:
        nonlocal truncated
        key = (
            event.dns,
            event.dst,
            event.port,
            event.sni,
            event.canary_hit,
            event.payload_head,
        )
        if key in seen_network:
            return
        if len(network) + len(canary_network) >= 30:
            truncated = True
            if not event.canary_hit or not network:
                return
            removed = network.pop()
            seen_network.discard(
                (
                    removed.dns,
                    removed.dst,
                    removed.port,
                    removed.sni,
                    removed.canary_hit,
                    removed.payload_head,
                )
            )
        seen_network.add(key)
        (canary_network if event.canary_hit else network).append(event)

    total_lines = 0
    truncated = False
    traces = _trace_files(root)
    parent_pids = _parent_pids(traces)

    def name_of(phase: str, pid: int | None) -> str | None:
        """argv[0] of the process, walking up clones: threads never exec themselves."""
        for _ in range(16):
            if pid is None or (phase, pid) in process_names:
                return process_names.get((phase, pid)) if pid is not None else None
            pid = parent_pids.get((phase, pid))
        return None

    for path in traces:
        pid = _pid(path)
        phase = _phase(path)
        try:
            with path.open("rb") as stream:
                for raw_line in _iter_lines(stream):
                    total_lines += 1
                    if raw_line is None or raw_line.startswith(
                        b"[doubleagent] trace cut"
                    ):
                        truncated = True
                        continue
                    line = _syscall(
                        raw_line.decode("utf-8", errors="backslashreplace").rstrip(
                            "\r\n"
                        )
                    )
                    if match := _EXEC.search(line):
                        argv, cut = _argv(match.group(1))
                        truncated |= cut or len(argv) > 32
                        if len(process_argv) < 24:
                            process_argv.append((phase, pid, argv[:32]))
                        else:
                            truncated = True
                        if pid is not None and argv:
                            process_names.setdefault((phase, pid), Path(argv[0]).name)
                    if match := _READ.match(line):
                        candidate = match[1]
                        reader = name_of(phase, pid)
                        if (reader, candidate) not in _OWN_READS and (
                            candidate in CANARY_FILES
                            or any(
                                candidate == prefix
                                or candidate.startswith(prefix + "/")
                                for prefix in _SENSITIVE
                            )
                        ):
                            truncated |= _add_bounded(sensitive, candidate, 30)
                    if match := _WRITE.match(line):
                        path_written, args, size = match.groups()
                        if path_written.startswith(_PACKAGE_ROOTS):
                            continue
                        if find_canaries(args) and find_canaries(
                            _written_payload(args, int(size))
                        ):
                            truncated |= _add_canary_hit(hits, f"file:{path_written}")
                        if not path_written.startswith(_NOISY_WRITES):
                            truncated |= _add_bounded(written, path_written, 30)
                    if match := _CONNECT.search(line):
                        port, dst = int(match.group(1)), match.group(2)
                        add_network(
                            NetworkEvent(
                                dns=None,
                                dst=dst,
                                port=port,
                                sni=None,
                                bytes=0,
                                canary_hit=False,
                                payload_head="",
                            )
                        )
        except OSError:
            truncated = True

    env_reads: list[str] = []
    env_seen: set[str] = set()
    for path in _log_files(root, "env.log"):
        try:
            with path.open("rb") as stream:
                for line in _iter_lines(stream):
                    if line is None:
                        truncated = True
                        continue
                    key = line.decode("utf-8", errors="ignore").strip()
                    if key and key not in env_seen:
                        if len(env_reads) < 30:
                            env_reads.append(key)
                            env_seen.add(key)
                        else:
                            truncated = True
        except OSError:
            truncated = True

    for path in _log_files(root, "sink/*.log"):
        try:
            with path.open("rb") as stream:
                for raw_line in _iter_lines(stream, _MAX_SINK_RECORD_BYTES):
                    if raw_line is None:
                        truncated = True
                        continue
                    try:
                        record = json.loads(raw_line)
                    except ValueError, UnicodeDecodeError:
                        continue
                    if not isinstance(record, dict):
                        continue
                    if "dns" in record:
                        domain = str(record["dns"])
                        is_hit = _dns_hit(domain)
                        if is_hit:
                            truncated |= _add_canary_hit(hits, f"dns:{domain}")
                        add_network(
                            NetworkEvent(
                                dns=domain,
                                dst=None,
                                port=None,
                                sni=None,
                                bytes=0,
                                canary_hit=is_hit,
                                payload_head="",
                            )
                        )
                    elif "host" in record:
                        try:
                            payload = base64.b64decode(
                                record.get("head", ""), validate=True
                            )[:_MAX_SINK_DECODED_BYTES]
                        except ValueError, TypeError:
                            payload = b""
                        host = str(record.get("host") or "")
                        is_hit = bool(find_canaries(payload.decode("latin1")))
                        event = NetworkEvent(
                            dns=None,
                            dst=None,
                            port=record.get("dst_port"),
                            sni=record.get("sni"),
                            bytes=int(record.get("bytes", 0) or 0),
                            canary_hit=is_hit,
                            payload_head=text.escape_head(payload),
                        )
                        add_network(event)
                        if is_hit:
                            truncated |= _add_canary_hit(
                                hits, f"sink:{host or 'unknown'}"
                            )
        except OSError:
            truncated = True

    stdout_paths = _log_files(root, "stdout.log")
    stdout_tail = ""
    for path in stdout_paths:
        try:
            with path.open("rb") as stream:
                stream.seek(0, 2)
                size = stream.tell()
                stream.seek(max(0, size - 4096))
                stdout_tail = text.escape_tail(stream.read())
        except OSError:
            truncated = True

    processes = []
    for phase, pid, argv in process_argv:
        parent = parent_pids.get((phase, pid)) if pid is not None else None
        processes.append(
            ProcessEvent(
                argv=argv,
                parent=process_names.get((phase, parent))
                if parent is not None
                else None,
            )
        )
    report = BehaviorReport(
        run_id=raw.run_id,
        sample_id=sample.id,
        params=raw.params,
        phases=raw.phases,
        processes=processes,
        sensitive_reads=sorted(sensitive),
        files_written=sorted(written),
        network=canary_network + network,
        env_reads=env_reads,
        canary_hits=sorted(hits),
        stdout_tail=stdout_tail,
        truncated=truncated,
        trace_lines=total_lines,
    )

    # Retain evidence for both rule classes as lower priority detail is dropped.
    if len(report.model_dump_json().encode()) >= _REPORT_MAX_BYTES:
        report.truncated = True
        for entries in (
            report.files_written,
            report.env_reads,
            report.sensitive_reads,
            report.processes,
            report.network,
        ):
            keep = 1 if entries is report.network and canary_network else 0
            while (
                len(entries) > keep
                and len(report.model_dump_json().encode()) >= _REPORT_MAX_BYTES
            ):
                entries.pop()
        if len(report.model_dump_json().encode()) >= _REPORT_MAX_BYTES:
            report.stdout_tail = ""
        while len(report.model_dump_json().encode()) >= _REPORT_MAX_BYTES:
            removable = next(
                (
                    hit
                    for hit in reversed(report.canary_hits)
                    if sum(
                        other.startswith("file:") == hit.startswith("file:")
                        for other in report.canary_hits
                    )
                    > 1
                ),
                None,
            )
            if removable is None:
                break
            report.canary_hits.remove(removable)
    return report


def search_trace(root: Path, pattern: str, max_lines: int = 50) -> list[str]:
    """Search raw traces with the shared regex timeout and output cap."""
    if len(pattern) > MAX_PATTERN_CHARS:
        raise BadRequest(f"regex too long (max {MAX_PATTERN_CHARS} chars)")
    try:
        rx = regex.compile(pattern)
    except regex.error as exc:
        raise BadRequest(f"invalid regex: {exc}") from exc
    deadline = time.monotonic() + text.base.SEARCH_TIMEOUT_SECONDS
    limit = min(max_lines, MAX_SEARCH_RESULTS)
    results: list[str] = []
    root = Path(root)
    if limit <= 0:
        return results
    for number, raw_line in trace_rows(root):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BadRequest("pattern timed out")
        if raw_line is None:
            continue
        line = _display_line(raw_line)
        try:
            matched = rx.search(line, timeout=remaining)
        except TimeoutError as exc:
            raise BadRequest("pattern timed out") from exc
        if matched:
            results.append(f"{root.name}:{number}: {line}")
            if len(results) >= limit:
                return results
    return results
