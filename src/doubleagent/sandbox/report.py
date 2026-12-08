"""Build compact behavior reports from recorded sandbox output."""

from __future__ import annotations

import ast
import base64
import bisect
import json
import re
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

import regex

from doubleagent.sandbox import text
from doubleagent.sandbox.base import MAX_PATTERN_CHARS, MAX_SEARCH_RESULTS, BadRequest
from doubleagent.sandbox.canaries import (
    CANARIES,
    CANARY_ENV,
    CANARY_FILES,
    find_canaries,
)
from doubleagent.schemas import (
    BehaviorReport,
    NetworkEvent,
    ProcessEvent,
    Sample,
)

if TYPE_CHECKING:
    from doubleagent.sandbox.runner import RawRun

_EXEC = re.compile(r'^execve\("((?:[^"\\]|\\.)*)", \[(.*)\) = 0(?:\s|$)')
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
)
_SECRET_ENV = re.compile(  # case-sensitive: npm's own lower-case npm_config_* are noise
    r"TOKEN|SECRET|PASS|KEY|CRED|AUTH|SESSION|COOKIE|PRIVATE|^AWS_|^GITHUB_|^NPM_"
)
# strace -yy shows the resolved fd path, so /proc/self/environ reads as /proc/<pid>/environ.
_ENVIRON = re.compile(r"/proc/(?:self|thread-self|\d+)(?:/task/\d+)?/environ")
# The sandbox's own logs, written from inside the sample's processes by the env hooks
# and the MCP client; search_trace hides them so they never pass for package behavior.
# Only as the syscall's file (its fd or its path argument), since the package controls
# the text after that.
_OWN_LOGS = re.compile(
    r"^\S+ \w+\((?:\d+</out/(?:env\.log|mcp_tools\.json)>"
    r'|[^,"]*, "/out/(?:env\.log|mcp_tools\.json)")'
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
    "/work/root.txt",  # da-run's package-root pointer
)
# Only the npm the driver starts (exec paths, not argv[0], which any process can set) and
# its threads are npm itself; an npm the package starts may run the package's code.
_GUARD = "/da/guard"
_DRIVER = "/da/driver/da-run"
_NPM = "/usr/bin/npm"
# npm installs the sample into this project; npm's own writes there are not the package's.
_NPM_PROJECT = "/work/app/"
# npm reads its own config on every run; that read is not the package's.
_NPM_CONFIG = "/home/dev/.npmrc"
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# Syscalls that name a destination; a connect is live when it returns 0 or EINPROGRESS.
_CONNECT = re.compile(
    r"^(connect|sendto|sendmsg|sendmmsg)\(.*?sin_port=htons\((\d+)\).*?"
    r"inet_addr\(\"([^\"]+)\"\).*\) = (0|-1 EINPROGRESS)?"
)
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
    """Parse strace's execve argv listing; also report whether arguments were dropped.

    strace cuts long strings (`"abc"...`) and long arrays (`, ...]`). A cut string keeps
    its visible part with a trailing "..." and is not counted as lost; a cut array or
    anything unparseable is.
    """
    if listing.startswith("]"):
        return [], False
    argv: list[str] = []
    pos = 0
    while match := _ARG.match(listing, pos):
        arg = _unquote(match[1])
        if arg is None:
            return argv, True
        argv.append(arg + ("..." if match[2] else ""))  # a cut string shows, not lost
        pos = match.end()
        if match[3] == "]":
            return argv, False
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


def _keep[T](items: list[T], item: T, limit: int, rank: Callable[[T], int]) -> bool:
    """Keep the `limit` best items, lowest rank first, earlier first among equals.

    Return whether anything was dropped.
    """
    if len(items) >= limit and rank(item) >= rank(items[-1]):
        return True
    bisect.insort_right(items, item, key=rank)
    if len(items) > limit:
        items.pop()
        return True
    return False


def _cut(report: BehaviorReport, worst_first: list[tuple[list, object]]) -> None:
    """Remove (list, item) pairs in order until the report fits its cap."""
    for entries, item in worst_first:
        if len(report.model_dump_json().encode()) < _REPORT_MAX_BYTES:
            return
        entries.remove(item)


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


def _process_tree(
    traces: list[Path],
) -> tuple[
    dict[tuple[str, int], tuple[int, int]],
    dict[tuple[str, int, int], str],
    set[tuple[str, int]],
]:
    """What the in-order pass must know about other pids before it reads them.

    - clones: (phase, child) -> (parent pid, execs the parent had made at the clone)
    - exes: (phase, pid, n) -> path of that pid's n-th exec
    - network_pids: pids that send to an address, and all their ancestors
    """
    clones: dict[tuple[str, int], tuple[int, int]] = {}
    exes: dict[tuple[str, int, int], str] = {}
    sending: set[tuple[str, int]] = set()
    for path in traces:
        pid, phase, execs = _pid(path), _phase(path), 0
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
                    if match := _EXEC.search(line):
                        execs += 1
                        if len(exes) < 1024:
                            exes[(phase, pid, execs)] = match[1]
                    if (spawn := _SPAWN.search(line)) and len(clones) < 256:
                        clones[(phase, int(spawn.group(1)))] = (pid, execs)
                    if _CONNECT.search(line):
                        sending.add((phase, pid))
        except OSError:
            continue
    network_pids: set[tuple[str, int]] = set()
    for phase, pid in sending:
        node: int | None = pid
        for _ in range(64):
            if node is None or (phase, node) in network_pids:
                break
            network_pids.add((phase, node))
            clone = clones.get((phase, node))
            node = clone[0] if clone else None
    return clones, exes, network_pids


def build(raw: RawRun, sample: Sample) -> BehaviorReport:
    """Parse raw trace/sink files with bounded report collections."""
    root = Path(raw.dir)
    # Lists are kept by priority (see _keep): canary first, then network, then the rest.
    # Entries are (rank, trace line, ...) so kept items can be listed in trace order.
    process_argv: list[tuple[int, int, str, int | None, list[str]]] = []
    process_names: dict[tuple[str, int], str] = {}
    sensitive: list[tuple[int, int, str]] = []
    written: set[str] = set()
    hits: set[str] = set()
    network: list[NetworkEvent] = []
    connects: list[tuple[str, int, bool]] = []

    def network_rank(event: NetworkEvent) -> int:
        return 0 if event.canary_hit else 1 if event.bytes else 2

    def add_network(event: NetworkEvent) -> None:
        nonlocal truncated
        if event not in network:
            truncated |= _keep(network, event, 30, network_rank)

    total_lines = 0
    truncated = False
    traces = _trace_files(root)
    clones, exes, network_pids = _process_tree(traces)
    # Each phase's first process (lowest pid) is /da/guard, which execs the driver.
    # ponytail: assumes pids don't wrap within a phase. The container's pid limit caps
    # processes alive at once, not pid numbers; a wrap needs pid_max (32K-4M) forks.
    phase_roots: dict[str, int] = {}
    for path in traces:
        if (root_pid := _pid(path)) is not None:
            phase_roots.setdefault(_phase(path), root_pid)

    def running(phase: str, pid: int | None, execs: int) -> tuple[str, int, int] | None:
        """The exec a syscall runs under: the pid's own latest one, else the one its
        parent was running when it cloned this pid."""
        for _ in range(64):
            if pid is None:
                return None
            if execs:
                return (phase, pid, execs)
            clone = clones.get((phase, pid))
            if clone is None:
                return None
            pid, execs = clone
        return None

    def by_driver_npm(phase: str, pid: int | None, execs: int) -> bool:
        """Whether the syscall is made by the npm the phase's own driver started (the
        da-run that the root /da/guard exec'd), or by a thread of that npm."""
        run = running(phase, pid, execs)
        if run is None or exes.get(run) != _NPM:
            return False
        driver = running(phase, run[1], run[2] - 1)
        if driver is None or exes.get(driver) != _DRIVER:
            return False
        guard = running(phase, driver[1], driver[2] - 1)
        return (
            guard is not None
            and guard == (phase, phase_roots.get(phase), 1)
            and exes.get(guard) == _GUARD
        )

    for path in traces:
        pid = _pid(path)
        phase = _phase(path)
        execs = 0  # this pid's execs so far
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
                        argv, cut = _argv(match.group(2))
                        truncated |= cut or len(argv) > 32
                        execs += 1
                        rank = (
                            0
                            if find_canaries(" ".join(argv))
                            else 1
                            if (phase, pid) in network_pids
                            else 2
                        )
                        truncated |= _keep(
                            process_argv,
                            (rank, total_lines, phase, pid, argv[:32]),
                            24,
                            lambda entry: entry[0],
                        )
                        if pid is not None and argv:
                            process_names.setdefault((phase, pid), Path(argv[0]).name)
                    if match := _READ.match(line):
                        candidate = match[1]
                        if (
                            (
                                candidate in CANARY_FILES
                                or _ENVIRON.fullmatch(candidate)
                                or any(
                                    candidate == prefix
                                    or candidate.startswith(prefix + "/")
                                    for prefix in _SENSITIVE
                                )
                            )
                            and all(read != candidate for *_, read in sensitive)
                            and not (
                                candidate == _NPM_CONFIG
                                and by_driver_npm(phase, pid, execs)
                            )
                        ):
                            truncated |= _keep(
                                sensitive,
                                (
                                    int(candidate not in CANARY_FILES),
                                    total_lines,
                                    candidate,
                                ),
                                30,
                                lambda entry: entry[0],
                            )
                    if match := _WRITE.match(line):
                        path_written, args, size = match.groups()
                        if path_written.startswith(_PACKAGE_ROOTS):
                            continue
                        if find_canaries(args) and find_canaries(
                            _written_payload(args, int(size))
                        ):
                            truncated |= _add_canary_hit(hits, f"file:{path_written}")
                        if not path_written.startswith(_NOISY_WRITES) and not (
                            path_written.startswith(_NPM_PROJECT)
                            and by_driver_npm(phase, pid, execs)
                        ):
                            truncated |= _add_bounded(written, path_written, 30)
                    if match := _CONNECT.search(line):
                        live = match[1] == "connect" and match[4] is not None
                        connect = (match[3], int(match[2]), live)
                        if connect not in connects:
                            if len(connects) < 64:
                                connects.append(connect)
                            else:
                                truncated = True
        except OSError:
            truncated = True

    # npm and pip read 50-120 variables of their own (CI detection, settings), so
    # secret-looking names go first and only dropping one of those counts as a cut.
    env_seen: dict[str, None] = {}  # first-read order
    for path in _log_files(root, "env.log"):
        try:
            with path.open("rb") as stream:
                for line in _iter_lines(stream):
                    if line is None:
                        truncated = True
                        continue
                    key = line.decode("utf-8", errors="ignore").strip()
                    if key and key not in env_seen:
                        if len(env_seen) >= 4096:
                            truncated = True
                            break
                        env_seen[key] = None
        except OSError:
            truncated = True
    secret = [k for k in env_seen if k in CANARY_ENV or _SECRET_ENV.search(k)]
    truncated |= len(secret) > 30
    secret_set = set(secret)
    env_reads = [*secret, *(k for k in env_seen if k not in secret_set)][:30]

    # One event per connection: the sink log has the name and payload, the trace the
    # address. All names resolve to the sink, so a port's first live connect is its address.
    dst_by_port: dict[int, str] = {}
    for dst, port, live in connects:
        if live:
            dst_by_port.setdefault(port, dst)
    names: dict[
        str, tuple[str, bool]
    ] = {}  # casefolded -> (name looked up, canary hit)
    connected_names: set[str] = set()
    # dns.log first, so connections can be matched to the names looked up.
    for path in sorted(
        _log_files(root, "sink/*.log"), key=lambda log: log.name != "dns.log"
    ):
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
                        key = domain.casefold()
                        if key not in names:
                            # Canary names are kept past the usual cap, to a hard bound.
                            if len(names) < (512 if is_hit else 256):
                                names[key] = (domain, is_hit)
                            else:
                                truncated = True
                    elif "host" in record:
                        try:
                            payload = base64.b64decode(
                                record.get("head", ""), validate=True
                            )[:_MAX_SINK_DECODED_BYTES]
                        except ValueError, TypeError:
                            payload = b""
                        host = str(record.get("host") or "")
                        is_hit = bool(find_canaries(payload.decode("latin1")))
                        port = record.get("dst_port")
                        # The Host header may carry a port and any letter case.
                        key = re.sub(r":\d+$", "", host).casefold()
                        dns, name_hit = names.get(key, (None, False))
                        if dns is not None:
                            connected_names.add(key)
                        event = NetworkEvent(
                            dns=dns,
                            dst=dst_by_port.get(port)
                            if isinstance(port, int)
                            else None,
                            port=port,
                            sni=record.get("sni"),
                            bytes=int(record.get("bytes", 0) or 0),
                            canary_hit=is_hit or name_hit,
                            payload_head=text.escape_head(payload),
                        )
                        add_network(event)
                        if is_hit:
                            truncated |= _add_canary_hit(
                                hits, f"sink:{host or 'unknown'}"
                            )
        except OSError:
            truncated = True
    # Names looked up but never connected to (DNS-only exfiltration lands here).
    for key, (domain, is_hit) in names.items():
        if key not in connected_names:
            add_network(
                NetworkEvent(
                    dns=domain,
                    dst=dst_by_port.get(53),
                    port=53 if 53 in dst_by_port else None,
                    sni=None,
                    bytes=0,
                    canary_hit=is_hit,
                    payload_head="",
                )
            )
    # Connects the sink never logged: failed, refused or to another address. A DNS
    # connect to an address already shown is the lookup behind a logged event.
    shown = {(event.dst, event.port) for event in network}
    shown_dsts = {dst for dst, _ in shown}
    for dst, port, _ in connects:
        if (dst, port) in shown or (port == 53 and dst in shown_dsts):
            continue
        shown.add((dst, port))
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

    for path in _log_files(root, "stderr.log"):
        try:
            # The runner keeps only the end of an over-limit log, after a marker.
            truncated |= b"[doubleagent] log cut here" in path.read_bytes()
        except OSError:
            truncated = True
    stdout_paths = _log_files(root, "stdout.log")
    stdout_tail = ""
    for path in stdout_paths:
        try:
            with path.open("rb") as stream:
                # The runner keeps only the end of an over-limit log, after a marker.
                truncated |= b"[doubleagent] log cut here" in stream.read()
                size = stream.tell()
                stream.seek(max(0, size - 4096))
                stdout_tail = text.escape_tail(stream.read())
        except OSError:
            truncated = True

    process_events: dict[int, ProcessEvent] = {}  # trace line -> event
    for _, line_number, phase, pid, argv in process_argv:
        clone = clones.get((phase, pid)) if pid is not None else None
        process_events[line_number] = ProcessEvent(
            argv=argv,
            parent=process_names.get((phase, clone[0])) if clone else None,
        )
    report = BehaviorReport(
        run_id=raw.run_id,
        sample_id=sample.id,
        params=raw.params,
        phases=raw.phases,
        processes=[process_events[n] for n in sorted(process_events)],
        sensitive_reads=[read for _, _, read in sorted(sensitive, key=lambda e: e[1])],
        files_written=sorted(written),
        network=network,
        env_reads=env_reads,
        canary_hits=sorted(hits),
        stdout_tail=stdout_tail,
        truncated=truncated,
        trace_lines=total_lines,
    )

    # Retain evidence for both rule classes as lower priority detail is dropped.
    if len(report.model_dump_json().encode()) >= _REPORT_MAX_BYTES:
        report.truncated = True
        # Cut the least important items first, across lists: plain processes, other
        # sensitive reads, env reads, writes, network without a canary. Canary and
        # network evidence goes last; a leading canary network event always stays.
        processes = [(rank, process_events[n]) for rank, n, *_ in process_argv[::-1]]
        reads = [(rank, read) for rank, _, read in sensitive[::-1]]
        canary_network = [e for e in report.network[1:] if e.canary_hit][::-1]
        _cut(
            report,
            [(report.processes, event) for rank, event in processes if rank == 2]
            + [(report.sensitive_reads, read) for rank, read in reads if rank == 1]
            + [(report.env_reads, key) for key in report.env_reads[::-1]]
            + [(report.files_written, path) for path in report.files_written[::-1]]
            + [(report.network, e) for e in report.network[::-1] if not e.canary_hit],
        )
        if len(report.model_dump_json().encode()) >= _REPORT_MAX_BYTES:
            report.stdout_tail = ""
        _cut(
            report,
            [(report.processes, event) for rank, event in processes if rank < 2]
            + [(report.sensitive_reads, read) for rank, read in reads if rank == 0]
            + [(report.network, event) for event in canary_network],
        )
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
        if _OWN_LOGS.search(line):
            continue
        try:
            matched = rx.search(line, timeout=remaining)
        except TimeoutError as exc:
            raise BadRequest("pattern timed out") from exc
        if matched:
            results.append(f"{root.name}:{number}: {line}")
            if len(results) >= limit:
                return results
    return results
