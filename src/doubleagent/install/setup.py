"""`doubleagent setup`: one-time preparation of podman, the image and the key.

The checks run in a VM (a podman machine) that shares only the DoubleAgent data
folder. The key file and the verdict cache stay outside it, so malware that escapes
the container cannot read the key or change saved verdicts.
"""

import getpass
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

from dotenv import dotenv_values

from doubleagent import runtime
from doubleagent.install import cache, hook, registry
from doubleagent.sandbox import observed, podman, runner

MACHINE = "doubleagent"
KEY_NAME = "OPENROUTER_API_KEY"
TEST_PACKAGE = "npm:ms@2.1.3"
INSTALL_PODMAN = {
    "Darwin": "Install podman: brew install podman",
    "Linux": (
        "Install podman with your package manager "
        "(e.g. sudo apt install podman or sudo dnf install podman)"
    ),
}
NO_KVM = (
    "A VM needs KVM, and this machine has none (/dev/kvm is missing). "
    "If you leave CONTAINER_CONNECTION unset, DoubleAgent runs on host podman: "
    "packages are then checked with only the container wall, without the VM "
    "around it, so a container escape would reach your own account."
)
NOT_DEDICATED = (
    "The data folder {path} is shared with the VM, so it must hold only DoubleAgent "
    "data. Set DOUBLEAGENT_HOME to a dedicated folder, for example ~/.cache/doubleagent."
)

# What the data folder may already hold: what earlier DoubleAgent runs left there,
# and the file macOS Finder adds to folders it shows.
DATA_ENTRIES = {"data", "runs", "tmp", "seccomp.json", ".DS_Store"}

NO_KEY = "No key entered. Run setup again and paste your OpenRouter API key."
# A setting line the way dotenv reads it: optional `export`, spaces around `=`.
SETTING = re.compile(r"\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=")

UNREADABLE = (
    "podman gave output setup cannot read: "
    f"run `podman machine inspect {MACHINE}` to see it."
)


class Machine(NamedTuple):
    state: str  # lower case, e.g. "running"
    mounts: list[tuple[str, str]]  # (source, target) folders the VM shares


Run = Callable[..., subprocess.CompletedProcess]


class SetupError(Exception):
    """A step failed; the message says what the user can do."""


def setup(
    run: Run = subprocess.run,
    ask: Callable[[str], str] = getpass.getpass,
    system: Callable[[], str] = platform.system,
    has_kvm: Callable[[], bool] = lambda: Path("/dev/kvm").exists(),
    replace_key: bool = False,
    skip_test: bool = False,
) -> int:
    """Run every step in order; the first failure stops with a fix. Returns the exit code."""
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(line_buffering=True)  # in order even through a pipe
    this_system = system()
    try:
        find_podman(this_system)
        data = check_data_folder()
        # Asked early so a typo costs seconds, not a finished image build.
        key = choose_key(ask, replace_key)
        create_data_folder(data)
        ensure_machine(run, data, this_system, has_kvm)
        connect_to_machine()
        build_image()
        save_settings(key)
        if not skip_test:
            check_test_package()
    except SetupError as error:
        print(error)
        return 1
    print("Next: add the Claude Code plugin (see the README).")
    return 0


def find_podman(system: str) -> None:
    if shutil.which("podman") is None:
        raise SetupError(INSTALL_PODMAN.get(system, INSTALL_PODMAN["Linux"]))
    print("podman found.")


def choose_key(ask: Callable[[str], str], replace_key: bool) -> str:
    path = runtime.config_file()
    saved = dotenv_values(path).get(KEY_NAME) if path.is_file() else None
    if saved and not replace_key:
        print("Keeping your saved OpenRouter key.")
        return saved
    sys.stdout.flush()  # not a terminal: earlier lines would otherwise appear after the prompt
    try:
        key = ask("OpenRouter API key: ").strip()
    except (EOFError, KeyboardInterrupt) as error:
        raise SetupError(NO_KEY) from error
    if not key:
        raise SetupError(NO_KEY)
    if not re.fullmatch(r'[^\s"]+', key):
        raise SetupError(
            "The key contains spaces, quotes or line breaks. "
            "Paste only the key, then run setup again."
        )
    return key


def check_data_folder() -> Path:
    """The folder the VM shares must not expose the key, the verdicts or the repo."""
    given = runner.data_home()
    data = given.resolve()
    if given != data:
        raise SetupError(
            f"The VM shares the real path, so set DOUBLEAGENT_HOME to the real, absolute folder {data}"
        )
    protected = [
        Path.home().resolve(),
        runtime.config_file().resolve(),
        cache.home().resolve(),
    ]
    exposes_secrets = any(path.is_relative_to(data) for path in protected)
    if exposes_secrets or _holds_other_files(data):
        raise SetupError(NOT_DEDICATED.format(path=data))
    return data


def _holds_other_files(data: Path) -> bool:
    if not data.is_dir():
        return False
    return any(entry.name not in DATA_ENTRIES for entry in data.iterdir())


def create_data_folder(data: Path) -> None:
    data.mkdir(parents=True, exist_ok=True)
    print(f"Data folder: {data}")


def ensure_machine(
    run: Run, data: Path, system: str, has_kvm: Callable[[], bool]
) -> None:
    if system == "Linux" and not has_kvm():
        raise SetupError(NO_KVM)
    machine = _inspect_machine(run)
    if machine is None:
        # One volume replaces podman's default mount of the home folder.
        _podman(run, ["machine", "init", MACHINE, "--volume", f"{data}:{data}"])
        print(f"Created the {MACHINE} VM.")
        _start_machine(run)
        return
    _require_only_data_mounted(machine.mounts, data)
    state = machine.state
    if state == "running":
        print(f"The {MACHINE} VM is running.")
    elif state == "stopped":
        _start_machine(run)
    else:
        raise SetupError(
            f"The {MACHINE} VM is {state or 'in an unknown state'}. "
            "Wait a moment, then run setup again."
        )


def connect_to_machine() -> None:
    """Point podman at the VM for this run, leaving the user's own default alone."""
    os.environ["CONTAINER_CONNECTION"] = MACHINE
    os.environ["DOUBLEAGENT_ARCH"] = "host"
    try:
        observed.require_rootless_podman()
    except (RuntimeError, subprocess.CalledProcessError) as error:
        raise SetupError(
            f"Podman is not reachable and rootless through the {MACHINE} VM ({error}). "
            f"Try: podman machine stop {MACHINE} && podman machine start {MACHINE}"
        ) from error
    print("podman is reachable and rootless through the VM.")


def build_image() -> None:
    print("Building the image for this chip. The first time this takes a few minutes.")
    try:
        podman.build_images()
    except subprocess.CalledProcessError as error:
        raise SetupError(
            f"Building the image failed ({error}). Fix the podman error above and run setup again."
        ) from error


def save_settings(key: str) -> None:
    path = runtime.config_file()
    _write_config(
        path,
        {
            KEY_NAME: f'"{key}"',
            "DOUBLEAGENT_ARCH": "host",
            "CONTAINER_CONNECTION": MACHINE,
        },
    )
    print(f"Saved settings to {path}.")


def check_test_package() -> None:
    runtime.load_env_files.cache_clear()
    print(f"Checking {TEST_PACKAGE} (Safe expected, about $0.01).")
    try:
        verdict = hook.check_package(registry.parse_spec(TEST_PACKAGE))
    except Exception as error:
        # Provider errors can quote part of the key, so only the type is shown.
        raise SetupError(
            f"The test check failed ({type(error).__name__}). "
            "Check your key and network, then run `doubleagent setup` again."
        ) from error
    print(f"Test check: {verdict.name} {verdict.version} is {verdict.label}.")


def _inspect_machine(run: Run) -> Machine | None:
    """The machine's state and mounts, or None when it does not exist."""
    result = run(
        ["podman", "machine", "inspect", MACHINE], capture_output=True, text=True
    )
    if result.returncode == 0:
        return _read_machine(result.stdout)
    listing = run(
        ["podman", "machine", "list", "--format", "json"],
        capture_output=True,
        text=True,
    )
    if listing.returncode == 0 and MACHINE not in _listed_names(listing.stdout):
        return None
    raise SetupError(
        f"Could not inspect the {MACHINE} VM: {result.stderr.strip() or 'no error text'}"
    )


def _read_machine(text: str) -> Machine:
    try:
        info = json.loads(text)[0]
        state = info["State"].lower()
        config = Path(info["ConfigDir"]["Path"]) / f"{MACHINE}.json"
        return Machine(state, _read_mounts(config))
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as error:
        raise SetupError(UNREADABLE) from error


def _read_mounts(config: Path) -> list[tuple[str, str]]:
    """`podman machine inspect` does not print the mounts; the machine's config file does."""
    mounts = json.loads(config.read_text()).get("Mounts") or []
    return [(m["Source"], m["Target"]) for m in mounts]


def _listed_names(text: str) -> list[str]:
    try:
        return [item["Name"].rstrip("*") for item in json.loads(text)]
    except (ValueError, LookupError, TypeError, AttributeError) as error:
        raise SetupError(UNREADABLE) from error


def _require_only_data_mounted(mounts: list[tuple[str, str]], data: Path) -> None:
    if mounts != [(str(data), str(data))]:
        shared = ", ".join(source for source, _ in mounts) or "none"
        raise SetupError(
            f"The {MACHINE} VM shares other folders ({shared}). "
            f"Remove it with `podman machine rm {MACHINE}` and run setup again."
        )


def _start_machine(run: Run) -> None:
    _podman(run, ["machine", "start", MACHINE])
    print(f"Started the {MACHINE} VM.")


def _podman(run: Run, args: list[str]) -> None:
    try:
        run(["podman", *args], check=True)
    except subprocess.CalledProcessError as error:
        raise SetupError(
            f"`podman {' '.join(args)}` failed. Fix the error above and run setup again."
        ) from error


def _write_config(path: Path, values: dict[str, str]) -> None:
    """Replace our settings, keep other lines. Never readable by others, even briefly."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    kept = []
    if path.is_file():
        kept = [
            line
            for line in path.read_text().splitlines()
            if (name := SETTING.match(line)) is None or name[1] not in values
        ]
    lines = [*kept, *(f"{name}={value}" for name, value in values.items())]
    temp = path.with_name(path.name + ".tmp")
    temp.unlink(missing_ok=True)
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as file:
            file.write("\n".join(lines) + "\n")
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)
