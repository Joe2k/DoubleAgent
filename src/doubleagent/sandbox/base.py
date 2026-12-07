"""The `Sandbox` protocol, its limits and its errors.

Every backend (`FakeSandbox` now, `RealSandbox` in S4) implements `Sandbox` and formats its
output with the helpers in `sandbox/text.py`, so agents see identical text from both.
"""

from typing import Protocol

from doubleagent.sandbox.canaries import CANARY_ENV
from doubleagent.schemas import BehaviorReport, RunParams

MAX_PATTERN_CHARS = 200  # longest regex accepted by search_trace / search_source
MAX_SEARCH_RESULTS = 50  # most lines one search returns
SEARCH_TIMEOUT_SECONDS = 2.0  # total regex time per search call, across all lines
MAX_READ_LINES = 200  # most lines one read_file call returns
MAX_SOURCE_FILE_BYTES = 8 * 1024 * 1024  # bigger files: search skips, read refuses
MAX_SOURCE_LINE_CHARS = 4096  # longer source lines are cut, keeping their start
STDOUT_TAIL_CHARS = 2048  # BehaviorReport.stdout_tail length, after escaping
# PAYLOAD_HEAD_CHARS (512) lives in schemas.py, where the NetworkEvent validator uses it.
# Env keys the image, da-run or the runner set (or that npm/pip/node/python read as their
# own config): a run's env change must not undo them, e.g. a FAKETIME in env_set would
# cancel clock_offset_days and NPM_CONFIG_NODE_OPTIONS would drop the env hook.
SANDBOX_ENV_KEYS = ("PATH", "HOME", "NODE_OPTIONS", "NODE_PATH")
SANDBOX_ENV_PREFIXES = (
    "LD_",
    "FAKETIME",
    "DA_",
    "NPM_CONFIG_",
    "PIP_",
    "PYTHON",
)


class SandboxError(Exception):
    """A request the sandbox refused; its message is safe to show the agent."""


class UnknownSample(SandboxError, KeyError):
    """No sample with that id."""


class BadRequest(SandboxError, ValueError):
    """Bad path, bad/oversized/timed-out pattern, bad line range, or no such run."""


def refuse_sandbox_env(params: RunParams) -> None:
    """`BadRequest` naming the first env key in `params` that the sandbox controls.

    Unsetting a canary key is allowed (it only removes the bait); setting one is not.
    """
    canaries = {k.upper() for k in CANARY_ENV}
    unset = (k for k in params.env_unset if k.upper() not in canaries)
    for key in sorted({*params.env_set, *unset}):
        upper = key.upper()
        if (
            upper in SANDBOX_ENV_KEYS
            or upper in canaries
            or upper.startswith(SANDBOX_ENV_PREFIXES)
        ):
            raise BadRequest(
                f"env key {key} is set by the sandbox; it cannot be changed"
            )


class Sandbox(Protocol):
    """Runs samples and exposes their traces and source to agents.

    Every method raises only `SandboxError` subclasses for bad input: `UnknownSample` for
    an unknown `sample_id`, `BadRequest` for everything else the caller got wrong.
    """

    def run_sample(self, sample_id: str, params: RunParams) -> BehaviorReport:
        """Run the sample once with `params` and return its report.

        The report's `run_id` is `<sample sha256[:12]>-<params.key()>`; pass it to
        `search_trace`. A backend that cannot produce a run for these params (e.g. a
        fixture that was never recorded) raises `BadRequest`.
        """
        ...

    def search_trace(self, run_id: str, pattern: str) -> list[str]:
        """Regex-search a run's raw strace output, one result per matching line.

        Results are `"<run_id>:<line>: <text>"` with 1-indexed line numbers and the line
        as strace printed it, then `text.read_lines` escaping; at most MAX_SEARCH_RESULTS.
        Patterns over MAX_PATTERN_CHARS, invalid patterns, patterns that run longer than
        SEARCH_TIMEOUT_SECONDS and unknown run ids raise `BadRequest`.
        """
        ...

    def list_files(self, sample_id: str) -> list[str]:
        """Sorted posix paths of the sample's source files, relative to its source root.

        Symlinks that point outside the source root are left out.
        """
        ...

    def read_file(
        self, sample_id: str, path: str, start: int = 1, end: int = MAX_READ_LINES
    ) -> str:
        """Lines `start..end` (1-indexed, inclusive) of a source file, formatted by
        `text.format_lines`: `"<n>: <text>"` per line, at most MAX_READ_LINES, then
        `[truncated: file has N lines]` if the file goes on. Lines over
        MAX_SOURCE_LINE_CHARS are cut (`text.cut_line`); files over MAX_SOURCE_FILE_BYTES
        raise `BadRequest`.

        Absolute paths, `..`, symlinks out of the source root, missing files, a bad range
        and `start` past the end of the file raise `BadRequest`.
        """
        ...

    def search_source(self, sample_id: str, pattern: str) -> list[str]:
        """Regex-search the sample's source files, one result per matching line.

        Results are `"<relpath>:<line>: <text>"` in `list_files` order, at most
        MAX_SEARCH_RESULTS. Shown lines are cut like `read_file`'s; a file over
        MAX_SOURCE_FILE_BYTES gives one `[skipped: <relpath> exceeds N bytes]` row instead.
        Pattern errors are as for `search_trace`.
        """
        ...

    def mcp_tool_list(self, sample_id: str) -> str:
        """The MCP server's tools/list output (JSON text) from its first run.

        `""` for samples that are not MCP servers. Prompt input for agents, not a tool.
        """
        ...
