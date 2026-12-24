"""Host orchestration, isolated phase evidence, and atomic run cache."""

import fcntl
import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from doubleagent.sandbox import canaries, podman, staging
from doubleagent.sandbox.base import refuse_sandbox_env
from doubleagent.schemas import PhaseResult, RunParams, Sample


def data_home(repo: Path = Path(__file__).parents[3]) -> Path:
    """Use DOUBLEAGENT_HOME, else the repo if a pyproject.toml sits beside the package (a checkout), else the user cache."""
    home = os.environ.get("DOUBLEAGENT_HOME")
    if home:
        return Path(home)
    if (repo / "pyproject.toml").exists():
        return repo
    cache_root = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return cache_root / "doubleagent"


_HOME = data_home()
SAMPLES = _HOME / "data" / "samples"
RUNS = _HOME / "runs" / "sandbox"
DEPS = RUNS.parent / "deps"
_IMAGE = "localhost/doubleagent-target:latest"
_MAX_ARTIFACT = 96 * 1024 * 1024
# /work holds the unpacked sample, npm's cache copy of the staged tarballs and the
# installed tree. Its pages count against the writing container's 1 GiB memory limit
# (with /tmp and npm itself), so it stays at half of that: a tree too big for it fails
# the install with ENOSPC instead of an out-of-memory kill.
WORK_MIB = 512
_ALLOWED_EVIDENCE = re.compile(
    r"(?:stdout|stderr)\.log|trace\.[a-z]+\.\d+|mcp_tools\.json|env\.log"
)
_MAX_EVIDENCE_FILE = 16 * 1024 * 1024
# Put where an over-limit trace lost its middle; report.build sets `truncated` on it.
TRACE_CUT = b"[doubleagent] trace cut here: the middle was over the size limit\n"
# Ends a trace that strace stopped writing because the evidence volume was full: the
# run went on, but its later syscalls are missing. report.build sets `truncated` on it.
TRACE_LOST = b"[doubleagent] trace cut here: the evidence volume was full, later lines are lost\n"
# What strace prints for each line it could not write. Not anchored to a line start:
# the sample shares stderr and could put bytes in front of strace's message.
_TRACE_WRITE_FAILED = re.compile(
    rb"strace: /out/(trace\.[a-z]+\.\d+): No space left on device"
)
# Starts the part of an over-limit stdout or stderr log that was kept (its end, which is
# what the report's stdout_tail reads); report.build sets `truncated` on it.
LOG_CUT = b"[doubleagent] log cut here: the start was over the size limit\n"


@dataclass(frozen=True)
class RawRun:
    run_id: str
    dir: Path
    params: RunParams
    phases: dict[str, PhaseResult]


def artifact_path(sample: Sample) -> Path:
    root = SAMPLES.resolve()
    candidate = (root / sample.artifact).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError("artifact path escapes sample directory")
    if not candidate.is_file():
        raise FileNotFoundError(candidate)
    if candidate.stat().st_size > _MAX_ARTIFACT:
        raise ValueError("artifact exceeds reader limits")
    with candidate.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != sample.sha256:
            raise ValueError("artifact digest mismatch")
    return candidate


def _completion(path: Path, run_id: str) -> dict[str, str] | None:
    try:
        marker = json.loads((path / "complete.json").read_text())
    except OSError, ValueError:
        return None
    if not isinstance(marker, dict) or marker.get("run_id") != run_id:
        return None
    return marker


def _complete(path: Path, run_id: str, sample: Sample) -> bool:
    marker = _completion(path, run_id)
    return (
        marker is not None
        and marker.get("sample_key") == _sample_key(sample)
        and isinstance(marker.get("params_key"), str)
    )


def _fingerprint(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


@functools.cache
def _image_key() -> str:
    """The built target and sink images' ids and the host code that shapes a run (the
    phase command, container limits, canaries): a run made by another image or setup
    is rebuilt, not reused."""
    digest = hashlib.sha256()
    for image in (podman.TARGET, podman.SINK):
        digest.update(podman.image_id(image).encode() + b"\0")
    for module in (__file__, podman.__file__, canaries.__file__):
        digest.update(Path(module).read_bytes())
    return digest.hexdigest()


def _sample_key(sample: Sample) -> str:
    return _fingerprint(
        sample.model_dump(
            mode="json",
            include={
                "sha256",
                "name",
                "ecosystem",
                "language",
                "mcp_command",
                "zip_password",
            },
        )
    )


def _read_run(path: Path, run_id: str, params: RunParams) -> RawRun:
    data = json.loads((path / "phases.json").read_text())
    return RawRun(
        run_id,
        path,
        params,
        {k: PhaseResult.model_validate(v) for k, v in data.items()},
    )


def _copy_evidence(source: Path, dest: Path) -> None:
    for entry in source.iterdir():
        if not _ALLOWED_EVIDENCE.fullmatch(entry.name):
            continue
        info = entry.lstat()
        if not entry.is_file() or entry.is_symlink():
            continue
        target = dest / entry.name
        if info.st_size <= _MAX_EVIDENCE_FILE:
            with entry.open("rb") as incoming, target.open("ab") as outgoing:
                shutil.copyfileobj(incoming, outgoing)
        elif entry.name.startswith("trace."):
            target.write_bytes(_cut_middle(entry))
        elif entry.name.endswith(".log"):
            with target.open("ab") as outgoing:  # phases append to one log
                outgoing.write(_keep_tail(entry))
    _mark_lost_traces(source, dest)


def _evidence_volume_was_full(source: Path) -> bool:
    """Whether /out was (nearly) full: what it held, in 4 KiB pages, within 1 MiB of
    its size. stdout.log and stderr.log are written outside it."""
    pages = sum(
        -(-entry.stat().st_size // 4096)
        for entry in source.iterdir()
        if entry.is_file() and entry.name not in ("stdout.log", "stderr.log")
    )
    return pages * 4096 >= podman.EVIDENCE_BYTES - 1024 * 1024


def _mark_lost_traces(source: Path, dest: Path) -> None:
    """End each trace strace reported it could not finish with TRACE_LOST. The sample
    shares stderr and could print strace's message itself, so it only counts when the
    volume really was full."""
    stderr = source / "stderr.log"
    if (
        not stderr.is_file()
        or stderr.is_symlink()
        or not _evidence_volume_was_full(source)
    ):
        return
    for name in sorted(set(_TRACE_WRITE_FAILED.findall(stderr.read_bytes()))):
        trace = dest / name.decode()
        if trace.is_file():
            with trace.open("rb+") as stream:
                stream.seek(0, os.SEEK_END)
                if stream.tell():
                    stream.seek(-1, os.SEEK_END)
                    if stream.read(1) != b"\n":
                        stream.write(b"\n")
                stream.write(TRACE_LOST)


def _cut_middle(path: Path) -> bytes:
    """Whole lines from the head and tail of a file, TRACE_CUT between, within the limit."""
    half = (_MAX_EVIDENCE_FILE - len(TRACE_CUT)) // 2
    with path.open("rb") as stream:
        head = stream.read(half)
        # One byte more, so a tail that already starts a line keeps that line.
        stream.seek(-half - 1, os.SEEK_END)
        tail = stream.read()
    return head[: head.rfind(b"\n") + 1] + TRACE_CUT + tail.partition(b"\n")[2]


def _keep_tail(path: Path) -> bytes:
    """LOG_CUT, then whole lines from the end of a file, within the limit."""
    with path.open("rb") as stream:
        # One byte more, so a tail that already starts a line keeps that line.
        stream.seek(-(_MAX_EVIDENCE_FILE - len(LOG_CUT)) - 1, os.SEEK_END)
        tail = stream.read()
    return LOG_CUT + tail.partition(b"\n")[2]


# npm/pip error codes and HTTP statuses that may not repeat on the next try.
_MAYBE_BLIP = re.compile(
    r"ETIMEDOUT|ECONNRESET|ECONNREFUSED|EAI_AGAIN|ENOTFOUND|ENETUNREACH|socket hang up"
    # pip (urllib3) when the network is down or slow
    r"|NewConnectionError|name resolution|Network is unreachable|Connection refused"
    r"|Max retries exceeded|Retrying \(|ConnectTimeout|ReadTimeout|ProxyError"
    # not a package name such as p-timeout, async-timeout or timeout-decorator
    r"|(?<![\w-])timed? ?out(?![\w-])"
    # HTTP statuses only next to HTTP words; a bare 571 may be a traceback line number.
    r"|\bE(?:429|5\d\d)\b|HTTP(?: error)? (?:429|5\d\d)"
    r"|(?:429|5\d\d) (?:Too Many|Internal Server|Bad Gateway|Service Unavailable|Gateway)",
    re.IGNORECASE,
)


def prefetch_dependencies(
    sample: Sample, dependencies: str
) -> tuple[Path | None, str, bool]:
    """Staged dependencies for the install phase (None when nothing could be staged),
    a note for stderr.log, and whether the run may be cached. A run after a full
    resolution that may pass next time (network, timeout, registry 5xx) is not: a
    cached run without the tree would be reused by every later call. A removed
    dependency or a package over the limits fails the same way every time."""
    declared = staging.check_declared(_declared(sample))
    if dependencies == "full" and declared:
        try:
            return resolve_dependencies(sample, declared), "", True
        except podman.PodmanError:
            raise  # podman itself is broken: fail the run, don't save one without deps
        # Network, registry or a refused/bad resolver answer: exact pins are next.
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            note = (
                "install: full dependency resolution failed, trying exact pins: "
                f"{str(exc)[:1024]}\n"
            )
            cacheable = isinstance(exc, ValueError) and not _MAYBE_BLIP.search(str(exc))
        try:
            staged = staging.stage_dependencies(declared, DEPS / sample.sha256)
        except (ValueError, OSError) as exc:
            cacheable = cacheable and isinstance(exc, ValueError)
            return None, f"{note}install: dependency staging failed: {exc}\n", cacheable
        return staged, note, cacheable
    return staging.stage_dependencies(declared, DEPS / sample.sha256), "", True


def resolve_dependencies(sample: Sample, declared: list[dict]) -> Path:
    """The full dependency tree, resolved online from a manifest built here (never the
    sample), downloaded and verified on the host, once per sample."""
    cache = DEPS / f"{sample.sha256}-full"
    if cache.is_dir():  # only ever created whole, by the rename below
        return cache
    npm = sample.language == "js"
    request = (
        staging.npm_manifest(declared)
        if npm
        else [item["name"] + item["spec"] for item in declared]
    )
    output_name = "package-lock.json" if npm else "pip-report.json"
    with tempfile.TemporaryDirectory(prefix="da-resolve-") as tmp:
        output = Path(tmp)
        result = podman.run_online(
            _IMAGE,
            ["/opt/venv/bin/python", "-I", "/da/driver/resolve.py", output_name],
            out_dir=output,
            env={"DA_RESOLVE": json.dumps(request)},
            timeout_s=180,
        )
        resolved = output / output_name
        if result.timed_out:
            raise RuntimeError("resolver timed out")  # may pass next time
        if result.exit_code != 0 or not resolved.is_file():
            errors = (output / "stderr.log").read_bytes()[-1024:]
            raise ValueError(f"resolver failed: {errors.decode(errors='replace')}")
        if resolved.stat().st_size > 8 * 1024 * 1024:
            raise ValueError("resolver output too large")
        data = resolved.read_bytes()
    DEPS.mkdir(parents=True, exist_ok=True)
    staged = Path(tempfile.mkdtemp(prefix=f".{sample.sha256}-full.", dir=DEPS))
    try:
        if npm:
            staging.stage_npm_lock(declared, data, staged)
        else:
            staging.stage_pip_report(data, staged)
        staged.rename(cache)  # all at once, so a concurrent run never sees half
    except OSError:
        if not cache.is_dir():
            raise
        # Another run of this sample finished first; keep its tree.
    finally:
        shutil.rmtree(staged, ignore_errors=True)
    return cache


def _declared(sample: Sample) -> list[dict]:
    """Every dependency the sample declares, read without network by metadata.py."""
    with (
        tempfile.TemporaryDirectory(prefix="da-meta-") as tmp,
        podman.ensure_sink() as sink,
    ):
        output = Path(tmp)
        result = podman.run_container(
            _IMAGE,
            [
                "/opt/venv/bin/python",
                "-I",
                "/da/driver/metadata.py",
                sample.ecosystem,
                sample.language,
            ],
            out_dir=output,
            env={"DA_PASSWORD": sample.zip_password or ""},
            timeout_s=30,
            sink=sink,
            inputs={"/input/artifact": artifact_path(sample)},
        )
        manifest = output / "dependencies.json"
        if result.timed_out:
            # An OSError, so it is not cached (may pass later); not RuntimeError, which
            # podman's own failures are and must not be swallowed.
            raise TimeoutError("dependency metadata step timed out")
        if (
            result.exit_code != 0
            or not manifest.is_file()
            or manifest.stat().st_size > 65536
        ):
            raise ValueError("could not read offline dependency metadata")
        specs = json.loads(manifest.read_bytes())
        if not isinstance(specs, list):
            raise ValueError("invalid dependency metadata")  # noqa: TRY004
    return specs


def _phases(sample: Sample, params: RunParams) -> tuple[str, ...]:
    supported = {"skill": {"execute"}, "mcp": {"install", "execute"}}
    return tuple(
        p for p in params.phases if p in supported.get(sample.ecosystem, params.phases)
    )


def run_in_sandbox(sample: Sample, params: RunParams | None = None) -> RawRun:
    params = params or RunParams()
    refuse_sandbox_env(params)
    artifact = artifact_path(sample)
    run_id = f"{sample.sha256[:12]}-{params.key()}"
    RUNS.mkdir(parents=True, exist_ok=True)
    final = RUNS / run_id
    expected = {
        "run_id": run_id,
        "sample_key": _sample_key(sample),
        "params_key": _fingerprint(
            params.model_dump(mode="json", exclude_defaults=True)
        ),
        # Not in params_key when it's the default; runs cached before full
        # dependencies existed have no entry and are rebuilt, not reused.
        "dependencies": params.dependencies,
        "image_key": _image_key(),
    }
    lock_path = RUNS / f".{run_id}.lock"
    with lock_path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        marker = _completion(final, run_id)
        image_free = {k: v for k, v in expected.items() if k != "image_key"}
        if (
            marker is not None
            and "sample_key" in marker
            and "dependencies" in marker
            and {k: v for k, v in marker.items() if k != "image_key"} != image_free
        ):
            raise ValueError("run ID conflicts with existing cache provenance")
        if marker == expected:
            try:
                cached = _read_run(final, run_id, params)
            except OSError, ValueError, AttributeError:
                pass
            else:
                if set(cached.phases) == set(_phases(sample, params)):
                    return cached
        if final.exists():
            shutil.rmtree(final)
        cache_tmp = Path(tempfile.mkdtemp(prefix=f".{run_id}.", dir=RUNS))
        phases: dict[str, dict] = {}
        infra_failed = False
        total_deadline = time.monotonic() + 300
        try:
            inputs = {"/input/artifact": artifact}
            cacheable = True
            if "install" in _phases(sample, params):
                try:
                    deps, note, cacheable = prefetch_dependencies(
                        sample, params.dependencies
                    )
                    if deps is not None:
                        inputs["/deps"] = deps
                except (ValueError, OSError) as exc:
                    # Install still runs offline without /deps: da-run then runs the
                    # package's own install scripts, which is where payloads live.
                    note = f"install: dependency staging failed: {str(exc)[:2048]}\n"
                    # Only a refusal repeats; a timeout or network error may not.
                    cacheable = isinstance(exc, ValueError)
                if note:
                    (cache_tmp / "stderr.log").write_text(note)
            # A distinct mount for every phase; untrusted code can write only to this
            # disposable output. The private bounded volume carries package state.
            with (
                podman.scratch_volume(size_mib=WORK_MIB) as work_volume,
                podman.ensure_sink() as sink,
            ):
                for phase in _phases(sample, params):
                    phase_out = Path(tempfile.mkdtemp(prefix="da-phase-"))
                    started = time.monotonic()
                    try:
                        remaining = total_deadline - time.monotonic()
                        if remaining <= 0:
                            result = podman.ContainerResult(None, True, 0.0)
                        else:
                            result = podman.run_container(
                                _IMAGE,
                                [
                                    # Unpack first, guarded but untraced: our unzip is
                                    # not sample behavior, and its paths would show how
                                    # the artifact was packed. On failure it leaves a
                                    # note and the traced phase stops without unpacking.
                                    "/bin/sh",
                                    "-c",
                                    '/da/guard /da/driver/da-run prepare || true; exec "$@"',
                                    "sh",
                                    "strace",
                                    "-ff",
                                    "-tt",
                                    "-yy",
                                    "-s",
                                    "256",
                                    "-e",
                                    # Vectored and positioned I/O too: node sends HTTP with writev.
                                    "trace=%file,%process,%network,read,write,readv,writev,pread64,pwrite64",
                                    "-o",
                                    f"/out/trace.{phase}",
                                    "/da/guard",
                                    "/da/driver/da-run",
                                    phase,
                                    sample.ecosystem,
                                ],
                                out_dir=phase_out,
                                env={
                                    "DA_PHASE": phase,
                                    "DA_LANGUAGE": sample.language,
                                    "DA_SAMPLE_NAME": sample.name,
                                    "DA_ECOSYSTEM": sample.ecosystem,
                                    "DA_PASSWORD": sample.zip_password or "",
                                    "DA_CLOCK_OFFSET_DAYS": str(
                                        params.clock_offset_days
                                    ),
                                    "DA_MCP_COMMAND": json.dumps(sample.mcp_command),
                                    "DA_MCP_CALL": json.dumps(
                                        params.mcp_call.model_dump(mode="json")
                                        if params.mcp_call
                                        else None
                                    ),
                                    "DA_SAMPLE_ENV": json.dumps(params.env_set),
                                    "DA_ENV_UNSET": json.dumps(params.env_unset),
                                },
                                timeout_s=min(120, remaining),
                                sink=sink,
                                inputs=inputs,
                                work_volume=work_volume,
                            )
                        _copy_evidence(phase_out, cache_tmp)
                        phases[phase] = {
                            "exit_code": result.exit_code,
                            "seconds": result.seconds,
                            "timed_out": result.timed_out,
                        }
                    except podman.PodmanError as exc:
                        # Podman itself failed. Keep what the phase already wrote and
                        # leave the run uncached so the next call retries it.
                        infra_failed = True
                        _copy_evidence(phase_out, cache_tmp)
                        with (cache_tmp / "stderr.log").open("a") as log:
                            log.write(f"{phase}: sandbox failure: {str(exc)[:1024]}\n")
                        phases[phase] = {
                            "exit_code": None,
                            "seconds": time.monotonic() - started,
                            "timed_out": False,
                        }
                    finally:
                        shutil.rmtree(phase_out, ignore_errors=True)
                sink.drain()
                # Sink context's private directory is removed at exit, so copy its
                # regular log files while the context is still alive.
                sink_dest = cache_tmp / "sink"
                sink_dest.mkdir()
                for name in ("dns.log", "conn.log"):
                    source = sink.log_dir / name
                    (sink_dest / name).touch()
                    if source.exists() and source.is_file() and not source.is_symlink():
                        shutil.copyfile(source, sink_dest / name)
            (cache_tmp / "phases.json").write_text(json.dumps(phases, sort_keys=True))
            if cacheable and not infra_failed:
                (cache_tmp / "complete.json").write_text(
                    json.dumps(expected, sort_keys=True)
                )
            os.replace(cache_tmp, final)
        except BaseException:
            shutil.rmtree(cache_tmp, ignore_errors=True)
            raise
        return _read_run(final, run_id, params)
