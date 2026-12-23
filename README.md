# DoubleAgent

Multi-agent malware detection. Strands agents judge whether an npm or PyPI package, MCP server or agent skill is
Safe or Malicious from its behavior inside a no-network podman sandbox. We compare three multi-agent architectures
against single-agent, rules-only and GuardDog baselines.

Case files: https://joe2k.github.io/DoubleAgent/ (five packages through every method, step by step, plus every
test sample's result). Rebuilt with `site/casefiles.py`.

## Setup

- Sandbox work needs an arm64 Linux VM with rootless podman. Agents and eval work fine on macOS using the fake sandbox.
- `uv sync`
- `cp .env.example .env` and set `OPENROUTER_API_KEY` (never commit `.env`).
- `./check.sh` runs ruff check, ruff format --check, ty check and pytest (`live` tests are skipped by default).

## Check one package

Inside the VM, with the samples under `data/samples/` and the manifests under `data/manifests/`:

```
PYTHONHASHSEED=0 uv run doubleagent check ppt-creator           # specialists, recorded sandbox run
PYTHONHASHSEED=0 uv run doubleagent check ppt-creator --fresh   # run the sandbox again first
PYTHONHASHSEED=0 uv run doubleagent check tqdm --arm pipeline   # single_agent, pipeline, specialists, followups
```

It prints each step as it happens (sandbox run, every agent tool call, the evidence check, the verdict), then
the verdict against the true label, with cost and time. No verdict is saved; several names run one
after another.

## Layout

```
src/doubleagent/
  schemas.py   shared contracts (Sample, RunParams, BehaviorReport, Verdict, Attempt, ...)
  runtime.py   shared runtime helpers
  cli.py       `doubleagent` entry point
  check.py     `doubleagent check`: one package, live, step by step
  sandbox/     Sandbox protocol, FakeSandbox, MCP server (run_sample, search_trace, ...)
  agents/      Strands agents: pipeline, specialists, followups
  eval/        dataset, baselines, runner, analysis
lib/llm-compat/  course LLM record/replay library (path dependency)
tests/
```
