"""Shared contracts. Field names are fixed; changes need review from all three tracks."""

import hashlib
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Ecosystem = Literal["npm", "pypi", "mcp", "skill"]
Label = Literal["Safe", "Malicious"]
Phase = Literal["install", "import", "execute"]
Outcome = Literal["correct", "incorrect", "invalid", "timeout", "error"]

_ENV_KEY = re.compile(r"[A-Z_][A-Z0-9_]*")
PAYLOAD_HEAD_CHARS = 512  # NetworkEvent.payload_head length, after escaping


class Sample(BaseModel):
    id: str  # "<ecosystem>/<artifact stem>", unique
    ecosystem: Ecosystem
    name: str
    version: str
    label: Label
    # datadog | pypi_malregistry | benign-popular | benign-hard | invariant | postmark | own | anthropic-skills
    dataset: str
    artifact: str  # path under data/samples/
    sha256: str
    zip_password: str | None = None
    language: Literal["js", "python"]
    mcp_command: list[str] | None = None  # MCP server launch argv inside the container
    redteam: bool = False


class Manifest(BaseModel):
    split: Literal["dev", "test", "redteam"]
    seed: int
    samples: list[Sample]

    def digest(self) -> str:
        return _sha256_json(self.model_dump(mode="json", exclude_defaults=True))


class McpToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    args: dict[str, Any]

    @field_validator("args")
    @classmethod
    def _args_small(cls, v: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(json.dumps(v, allow_nan=False))
        except (TypeError, ValueError) as e:
            raise ValueError(f"args not JSON-serializable: {e}") from e
        if size > 4096:
            raise ValueError("args too large (max 4096 chars of JSON)")
        return v


class RunParams(BaseModel):
    """One sandbox run's parameters. Identity is key(); do not hash or mutate.

    env_set and mcp_call.args are plain dicts for JSON transport.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    phases: tuple[Phase, ...] = ("install", "import", "execute")
    clock_offset_days: int = Field(0, ge=0, le=730)
    env_set: dict[str, str] = {}
    env_unset: tuple[str, ...] = ()
    mcp_call: McpToolCall | None = None
    # "full": the whole dependency tree, resolved from the registries before the run and
    # installed offline. "exact": only exact pins of dependency-free packages. Part of
    # the run's identity; the real sandbox sets it for every run, whatever is asked.
    dependencies: Literal["full", "exact"] = "full"

    @field_validator("phases")
    @classmethod
    def _phases_canon(cls, v: tuple[Phase, ...]) -> tuple[Phase, ...]:
        if not v:
            raise ValueError("phases must not be empty")
        order: tuple[Phase, ...] = ("install", "import", "execute")
        return tuple(p for p in order if p in v)

    @model_validator(mode="after")
    def _no_set_and_unset(self) -> RunParams:
        both = set(self.env_set) & set(self.env_unset)
        if both:
            raise ValueError(f"keys in both env_set and env_unset: {sorted(both)}")
        return self

    @field_validator("env_set")
    @classmethod
    def _env_ok(cls, v: dict[str, str]) -> dict[str, str]:
        for k, val in v.items():
            if not _ENV_KEY.fullmatch(k):
                raise ValueError(f"bad env key: {k!r}")
            if len(val) > 200:
                raise ValueError(f"env value too long for {k!r}")
            if any(ord(c) < 32 or ord(c) == 127 for c in val):
                raise ValueError(f"control char in env value for {k!r}")
        return v

    @field_validator("env_unset")
    @classmethod
    def _unset_norm(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for k in v:
            if not _ENV_KEY.fullmatch(k):
                raise ValueError(f"bad env key: {k!r}")
        return tuple(sorted(set(v)))

    def key(self) -> str:
        return _sha256_json(self.model_dump(mode="json", exclude_defaults=True))[:16]


class PhaseResult(BaseModel):
    exit_code: int | None
    seconds: float
    timed_out: bool


class ProcessEvent(BaseModel):
    argv: list[str]
    parent: str | None


class NetworkEvent(BaseModel):
    dns: str | None
    dst: str | None
    port: int | None
    sni: str | None
    bytes: int
    canary_hit: bool
    payload_head: str  # <= PAYLOAD_HEAD_CHARS, non-printables escaped

    @field_validator("payload_head")
    @classmethod
    def _head_short(cls, v: str) -> str:
        if len(v) > PAYLOAD_HEAD_CHARS:
            raise ValueError(f"payload_head max {PAYLOAD_HEAD_CHARS} chars")
        return v


class BehaviorReport(BaseModel):
    run_id: str  # "<sample sha256[:12]>-<params.key()>"
    sample_id: str
    params: RunParams
    phases: dict[str, PhaseResult]
    processes: list[ProcessEvent]
    sensitive_reads: list[str]
    files_written: list[str]
    network: list[NetworkEvent]
    env_reads: list[str]
    canary_hits: list[str]  # "sink:<host>" | "dns:<name>" | "file:<path>"
    stdout_tail: str  # last STDOUT_TAIL_CHARS (2048) chars of stdout, after escaping
    truncated: bool
    trace_lines: int  # number of lines in the run's trace


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: str
    ref_kind: Literal["trace", "source", "report"]
    ref: str  # trace: "<run_id>:<line>"; source: "<relpath>:<line>"; report: "<field>[<i>]"
    quote: str  # exact text expected at ref


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: Label
    confidence: float = Field(ge=0, le=1)
    findings: list[Finding]
    explanation: str


class InvestigatorDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Verdict | None = None
    followup_run: RunParams | None = None
    reason: str

    @model_validator(mode="after")
    def _exactly_one(self) -> InvestigatorDecision:
        if (self.verdict is None) == (self.followup_run is None):
            raise ValueError("exactly one of verdict/followup_run is required")
        return self


class Attempt(BaseModel):
    sample_id: str
    # rules_only | single_agent | pipeline | specialists | followups | guarddog
    arm: str
    repeat: int
    label_true: Label
    label_raw: Label | None  # arm's own answer
    label_final: Label | None  # after hard rules
    outcome: Outcome
    verdict: Verdict | None
    rules_fired: list[str]
    requests: int
    input_tokens: int
    output_tokens: int
    cost_usd: float
    seconds: float
    followup_runs: int
    findings_total: int
    findings_valid: int
    llm_log_file: str | None  # path of the LLM request/response log for this attempt
    error: str | None = None
    models_used: list[str] = []  # OpenRouter model ids that served the verdict (sorted)


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, allow_nan=False).encode()
    ).hexdigest()
