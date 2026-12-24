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
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "move_mount",
    "open_tree",
    "mount_setattr",
    "umount",
}
ALL_NEW_NAMESPACE_FLAGS = 0x7E020000


def profile() -> dict:
    return json.loads(PROFILE.read_text())


def rules_for(name: str, action: str) -> list[dict]:
    return [
        r for r in profile()["syscalls"] if name in r["names"] and r["action"] == action
    ]


def allowed_names(profile: dict) -> set[str]:
    """Names allowed with no condition; every capability is dropped, so capability-gated rules never apply."""
    names: set[str] = set()
    for rule in profile["syscalls"]:
        conditional = "caps" in rule.get("includes", {}) or bool(rule.get("args"))
        if rule["action"] == "SCMP_ACT_ALLOW" and not conditional:
            names |= set(rule["names"])
    return names


def test_unlisted_syscalls_are_refused():
    assert profile()["defaultAction"] == "SCMP_ACT_ERRNO"


def test_our_blocks_are_refused():
    assert not BLOCKED & allowed_names(profile())
    assert any(
        BLOCKED <= set(r["names"])
        for r in profile()["syscalls"]
        if r["action"] == "SCMP_ACT_ERRNO"
    )


def test_clone_cannot_make_namespaces():
    assert "clone" not in allowed_names(profile())
    (rule,) = rules_for("clone", "SCMP_ACT_ALLOW")
    assert rule["args"] == [
        {
            "index": 0,
            "value": ALL_NEW_NAMESPACE_FLAGS,
            "valueTwo": 0,
            "op": "SCMP_CMP_MASKED_EQ",
        }
    ]


def test_clone3_reports_not_implemented():
    assert "clone3" not in allowed_names(profile())
    (rule,) = rules_for("clone3", "SCMP_ACT_ERRNO")
    assert rule["errnoRet"] == 38


def test_strace_still_works():
    assert {"ptrace", "process_vm_readv"} <= allowed_names(profile())
