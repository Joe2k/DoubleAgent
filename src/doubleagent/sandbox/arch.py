"""Which chip the sandbox image is built and run for, and that chip's package-manager names."""

import os
import platform

PIP_PLATFORM: dict[str, str] = {"arm64": "aarch64", "amd64": "x86_64"}
NPM_CPU: dict[str, str] = {"arm64": "arm64", "amd64": "x64"}
_HOST_ARCH: dict[str, str] = {
    "arm64": "arm64",
    "aarch64": "arm64",
    "x86_64": "amd64",
    "AMD64": "amd64",
}


def arch() -> str:
    """The chip the image is built and run for: arm64 (the eval's), or the host's with
    DOUBLEAGENT_ARCH=host."""
    setting = os.environ.get("DOUBLEAGENT_ARCH", "arm64")
    if setting == "arm64":
        return "arm64"
    if setting != "host":
        raise ValueError(f"DOUBLEAGENT_ARCH must be 'arm64' or 'host', not {setting!r}")
    machine = platform.machine()
    if machine not in _HOST_ARCH:
        raise ValueError(
            f"DOUBLEAGENT_ARCH=host supports only arm64 and x86_64 machines, found {machine}"
        )
    return _HOST_ARCH[machine]
