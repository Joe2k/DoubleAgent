# DoubleAgent

## Goal

A multi-agent system that judges npm, PyPI, MCP-server and agent-skill artifacts as Safe or Malicious from their
behavior in a podman sandbox. Architectures:

- A: pipeline.
- B: parallel specialists plus a judge.
- C: B plus investigator-ordered follow-up sandbox runs.

Evaluated against a single-agent baseline, a rules-only baseline and GuardDog.

## Safety rules (non-negotiable)

- Never unzip or run malware samples outside the sandbox container.
- The sandbox container has no network. Detected connection *attempts* are the signal we want.
- DataDog samples come as password-protected zips. Keep them zipped until they're inside the container.
- Prefer Linux-targeting samples.
- Never commit real secrets. Use fake credentials as bait (e.g. a dummy `~/.aws/credentials`).

Samples must run on arm64 (no x86 ELF binaries).

## Global constraints

- Python 3.14, uv, `strands-agents[openai]==1.57.1`, `llm-compat[strands]` (path source `./lib/llm-compat`),
  `mcp>=1.20`, `pydantic>=2.11`, `python-dotenv`, `polars`, `matplotlib`.
- Models only via OpenRouter. Budget is $50 total. Keys live only in the gitignored `.env`.
- `PYTHONHASHSEED=0` for every recorded or replayed run; it must be in the environment when Python starts
  (e.g. `PYTHONHASHSEED=0 uv run ...`), loading it from `.env` is too late.
- Run identity: `run_id = <sample sha256[:12]>-<RunParams.key()>`; `RunParams.key()` is the identity. Never `hash()` a
  RunParams.
- Adding a field with a default to RunParams/Sample does not change existing keys/digests; changing or removing a
  field does.
- Schema field names in `schemas.py` are contracts shared by three tracks. Use them exactly.

## Layout

```
src/doubleagent/{schemas.py,runtime.py,cli.py,sandbox/,agents/,eval/}
lib/llm-compat/   tests/   data/samples/ (gitignored)   runs/ (gitignored)
```

## Parallel workflow

Three tracks: sandbox, agents, eval.

- Each track edits only its own package.
- Branches are named `<track>/<task>`; open PRs to `main`.
- Changes to `schemas.py` need a PR reviewed by all three teammates.
- Agents and eval build against `FakeSandbox` until the real sandbox lands.

## Conventions

- `./check.sh` must pass before a PR: ruff check, ruff format --check, ty check, pytest over `src tests`.
- Pytest markers: `live` (paid model calls, skipped by default) and `podman` (needs rootless podman).
- Eval writes one JSON per attempt (an `Attempt`) under `runs/`.
- Keep `DEVLOG.md` current: dated entries for decisions, results and dead ends.
