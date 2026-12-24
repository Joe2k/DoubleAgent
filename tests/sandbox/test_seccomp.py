"""The seccomp profile is podman's default allowlist plus our own blocks."""

import json
from pathlib import Path

PROFILE = Path(__file__).parents[2] / "src/doubleagent/sandbox/image/seccomp.json"
BLOCKED = {
    "unshare",
    "setns",
    "mount",
    "umount2",
    "pivot_root",
    "keyctl",
    "add_key",
    "request_key",
    "bpf",
}


def profile() -> dict:
    return json.loads(PROFILE.read_text())


def allowed_names(profile: dict) -> set[str]:
    """Names allowed without a capability; every capability is dropped, so capability-gated rules never apply."""
    names: set[str] = set()
    for rule in profile["syscalls"]:
        needs_capability = "caps" in rule.get("includes", {})
        if rule["action"] == "SCMP_ACT_ALLOW" and not needs_capability:
            names |= set(rule["names"])
    return names


def test_unlisted_syscalls_are_refused():
    assert profile()["defaultAction"] == "SCMP_ACT_ERRNO"


def test_our_blocks_are_never_allowed():
    assert not BLOCKED & allowed_names(profile())


def test_strace_still_works():
    assert {"ptrace", "process_vm_readv"} <= allowed_names(profile())
