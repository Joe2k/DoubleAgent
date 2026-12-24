"""Rootless target and private sink lifecycle. Each context owns one network."""

import os
import shutil
import subprocess
import tarfile
import tempfile
import time
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from doubleagent.sandbox.arch import arch
from doubleagent.sandbox.canaries import CANARY_ENV
from doubleagent.sandbox.observed import require_rootless_podman
from doubleagent.sandbox.paths import data_home, scratch_dir

PACKAGE = Path(__file__).parent
# `ulimit -f` counts 512-byte blocks: 131072 of them are 64 MiB, the same limit as --ulimit=fsize.
FSIZE_BLOCKS = 131072
TARGET = "localhost/doubleagent-target:latest"
SINK = "localhost/doubleagent-sink:latest"
EVIDENCE_BYTES = 64 * 1024 * 1024  # each phase's /out volume


class PodmanError(RuntimeError):
    """Podman itself failed to run the container (not the sample's own exit)."""


@dataclass(frozen=True)
class SinkInfo:
    ip: str
    log_dir: Path
    network: str
    container: str

    def drain(self) -> None:
        """Stop accepting traffic and wait for the sink to flush its accepted connections."""
        _podman("stop", "--time=5", self.container)
        if _podman("wait", self.container) != "0":
            raise RuntimeError("sink did not finish draining its logs")


@dataclass(frozen=True)
class ContainerResult:
    exit_code: int | None
    timed_out: bool
    seconds: float


def _podman(*args: str) -> str:
    return subprocess.check_output(["podman", *args], text=True, timeout=45).strip()


def image_id(image: str) -> str:
    return _podman("image", "inspect", "--format", "{{.Id}}", image)


def build_images() -> None:
    require_rootless_podman()
    for folder, image in (("image", TARGET), ("sink", SINK)):
        subprocess.run(
            ["podman", "build", f"--arch={arch()}", "-t", image, str(PACKAGE / folder)],
            check=True,
        )


def seccomp_profile() -> Path:
    """Copy the packaged profile into the data folder, which a podman machine VM can read."""
    content = (PACKAGE / "image/seccomp.json").read_bytes()
    staged = data_home() / "seccomp.json"
    # Comparing the bytes also replaces a stale copy left by an older package version.
    if staged.exists() and staged.read_bytes() == content:
        return staged
    # A private temp file per call, because sandboxes stage from many threads at once.
    with tempfile.NamedTemporaryFile(dir=staged.parent, delete=False) as partial:
        try:
            partial.write(content)
            partial.flush()
            os.chmod(partial.name, 0o644)  # not secret; podman reads it inside the VM
            os.replace(partial.name, staged)
        except BaseException:
            Path(partial.name).unlink(missing_ok=True)
            raise
    return staged


def _hardening() -> list[str]:
    return [
        f"--arch={arch()}",
        "--pull=never",
        "--http-proxy=false",
        "--userns=keep-id:uid=1000,gid=1000",
        "--user=1000:1000",
        "--read-only",
        "--read-only-tmpfs=false",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={seccomp_profile()}",
        "--tmpfs=/tmp:rw,exec,nosuid,nodev,size=256m,mode=1777",
        "--pids-limit=256",
        "--memory=1g",
        "--memory-swap=1g",
        "--cpus=1",
        "--ulimit=fsize=67108864:67108864",
        "--log-driver=none",
    ]


@contextmanager
def ensure_sink() -> Generator[SinkInfo]:
    """An internal-only network and fresh private logs, including for concurrent runs."""
    require_rootless_podman()
    token = uuid.uuid4().hex
    network = f"da-sbx-{token}"
    name = f"da-sink-{token}"
    with tempfile.TemporaryDirectory(prefix="da-sink-", dir=scratch_dir()) as directory:
        _podman("network", "create", "--internal", "--disable-dns", network)
        try:
            _podman(
                "run",
                "-d",
                "--name",
                name,
                *_hardening(),
                "--network",
                network,
                "--sysctl=net.ipv4.ip_unprivileged_port_start=0",
                "-v",
                f"{directory}:/logs:Z",
                SINK,
            )
            deadline = time.monotonic() + 10
            while subprocess.run(
                ["podman", "exec", name, "test", "-f", "/tmp/ready"], check=False
            ).returncode:
                if time.monotonic() >= deadline:
                    raise RuntimeError("sink failed to become ready")
                time.sleep(0.1)
            ip = _podman(
                "inspect",
                "-f",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                name,
            )
            yield SinkInfo(ip, Path(directory), network, name)
        finally:
            try:
                _podman("rm", "-f", "--time=0", "--ignore", name)
            finally:
                _podman("network", "rm", network)


def run_container(
    image: str,
    argv: list[str],
    *,
    out_dir: Path,
    env: dict[str, str],
    timeout_s: float,
    sink: SinkInfo,
    inputs: dict[str, Path] | None = None,
    work_volume: str | None = None,
) -> ContainerResult:
    with scratch_volume(EVIDENCE_BYTES // 1024**2) as evidence_volume:
        try:
            return _execute(
                image,
                argv,
                out_dir,
                env,
                timeout_s,
                sink,
                inputs,
                work_volume,
                evidence_volume,
            )
        finally:
            # Traces written before a podman failure are still evidence.
            _export_output(evidence_volume, out_dir)


def run_online(
    image: str, argv: list[str], *, out_dir: Path, env: dict[str, str], timeout_s: float
) -> ContainerResult:
    """Like run_container, hardened the same, but on podman's default network with
    internet and no sink. Only for resolve.py, which gets no sample and runs no package
    code; samples always run through run_container."""
    # No bait home and no canary env: this container reaches the real registries.
    env = env | {"DA_NO_BAIT": "1"}
    with scratch_volume(64) as evidence_volume:
        try:
            return _execute(
                image,
                argv,
                out_dir,
                env,
                timeout_s,
                None,
                None,
                None,
                evidence_volume,
                canaries=False,
            )
        finally:
            _export_output(evidence_volume, out_dir)


def _export_output(volume: str, out_dir: Path) -> None:
    """Copy regular, top-level evidence after the target has stopped."""
    holder = volume.replace("da-work-", "da-holder-", 1)
    with (
        tempfile.TemporaryFile() as errors,  # a file, so a chatty podman can't block
        subprocess.Popen(
            ["podman", "cp", f"{holder}:/scratch/.", "-"],
            stdout=subprocess.PIPE,
            stderr=errors,
        ) as copy,
    ):
        assert copy.stdout is not None
        total = 0
        with tarfile.open(fileobj=copy.stdout, mode="r|") as archive:
            for member in archive:
                name = Path(member.name)
                if (
                    not member.isfile()
                    or len(name.parts) != 1
                    or name.name in (".", "..", "stdout.log", "stderr.log")
                ):
                    continue
                total += member.size
                if total > 64 * 1024**2:
                    raise ValueError("output export exceeds scratch capacity")
                data = archive.extractfile(member)
                if data is not None:
                    with data, (out_dir / name.name).open("xb") as output:
                        shutil.copyfileobj(data, output)
        # tarfile stops at the first end block; podman dies of SIGPIPE if the rest is unread.
        while copy.stdout.read(65536):
            pass
        copy.stdout.close()
        if copy.wait(timeout=15):
            errors.seek(0)
            reason = errors.read(1024).decode("utf-8", "replace").strip()
            raise RuntimeError(f"could not export container evidence: {reason}")


def _execute(
    image,
    argv,
    out_dir,
    env,
    timeout_s,
    sink,
    inputs,
    work_volume,
    evidence_volume,
    *,
    canaries=True,
):
    name = "da-target-" + uuid.uuid4().hex
    out_dir.mkdir(parents=True, exist_ok=True)
    network = ["--network", sink.network, "--dns", sink.ip] if sink else []
    opts = [
        *network,
        "--hostname=dev-laptop",
        "--tmpfs=/home/dev:rw,exec,size=256m,U,mode=0700",
        "-v",
        f"{evidence_volume}:/out",
    ]
    if work_volume is not None:
        if (
            not work_volume.startswith("da-work-")
            or not work_volume.replace("-", "").isalnum()
        ):
            raise ValueError("invalid scratch volume name")
        opts.extend(["-v", f"{work_volume}:/work:U"])
    for dest, source in (inputs or {}).items():
        opts.extend(["-v", f"{source.resolve(strict=True)}:{dest}:ro,z"])
    for key, val in (
        (CANARY_ENV if canaries else {}) | env | {"PYTHONHASHSEED": "0"}
    ).items():
        opts.extend(["--env", f"{key}={val}"])
    code = None
    try:
        subprocess.run(
            ["podman", "create", "--name", name, *_hardening(), *opts, image, *argv],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=180,
        )
        started = time.monotonic()
        with (
            (out_dir / "stdout.log").open("wb") as stdout,
            (out_dir / "stderr.log").open("wb") as stderr,
        ):
            proc = subprocess.run(
                ["sh", "-c", f'ulimit -f {FSIZE_BLOCKS} && exec "$@"', "sh"]
                + ["podman", "start", "--attach", name],
                check=False,
                timeout=timeout_s,
                stdout=stdout,
                stderr=stderr,
            )
            code = proc.returncode
            if code == 125:
                # 125 is also podman's own failure code; the container state tells them
                # apart, so a sample that exits 125 keeps its run.
                state = _podman(
                    "inspect", "-f", "{{.State.Error}}|{{.State.ExitCode}}", name
                )
                error, exit_code = state.rsplit("|", 1)
                if error or exit_code != "125":
                    raise PodmanError(
                        f"Podman run failed: {error or 'no exit 125 in container'}; "
                        f"see {out_dir / 'stderr.log'}"
                    )
    except subprocess.TimeoutExpired as exc:
        if exc.cmd[1] == "create":
            raise
    finally:
        _podman("rm", "-f", "--time=0", "--ignore", name)
    return ContainerResult(code, code is None, time.monotonic() - started)


@contextmanager
def scratch_volume(size_mib: int = 256) -> Generator[str]:
    """Keep a size-limited tmpfs mounted between phase containers."""
    require_rootless_podman()
    token = uuid.uuid4().hex
    name = "da-work-" + token
    holder = "da-holder-" + token
    _podman(
        "volume",
        "create",
        "--opt=type=tmpfs",
        "--opt=device=tmpfs",
        # node_modules trees are many small files: 256 inodes per MiB.
        f"--opt=o=size={int(size_mib)}m,mode=1777,nr_inodes={int(size_mib) * 256}",
        name,
    )
    try:
        _podman(
            "run",
            "-d",
            "--name",
            holder,
            *_hardening(),
            "--network=none",
            "--entrypoint=sleep",
            "-v",
            f"{name}:/scratch",
            TARGET,
            "infinity",
        )
        yield name
    finally:
        try:
            _podman("rm", "-f", "--time=0", "--ignore", holder)
        finally:
            _podman("volume", "rm", name)
