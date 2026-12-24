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

## Check installs in Claude Code

Every npm or PyPI package Claude installs is first run in a container inside a local VM. If the agents judge it
Malicious, Claude asks you before installing and shows the evidence. In unattended runs (no terminal, or
bypass-permissions mode) it blocks the install instead. If a check fails (podman down, no key, out of time), Claude
asks, or in unattended runs only shows a note.

You need macOS, plus podman and an OpenRouter key. Linux is untested so far and needs KVM; without KVM it is not
supported yet. A new package version costs about $0.01 on your key. Nothing is sent to us.

```
uv tool install git+https://github.com/Joe2k/DoubleAgent
doubleagent setup
/plugin marketplace add Joe2k/DoubleAgent
/plugin install install-check@doubleagent
```

The first two run in your shell, the last two inside Claude Code. `doubleagent setup` makes a dedicated podman
machine, builds the sandbox image and saves your key to `~/.config/doubleagent/env`.

What is checked: the packages named in the install command, not their dependencies. Runners such as `npx`,
`uvx` and `pipx run` count as installs, `npm create vite` checks `create-vite`, and `uv run --with X` checks X. Installs that name no package (`npm install`, `npm ci`, `pip install`
alone) pass with no check and no message. Packages in a requirements or constraints file (`pip install -r/-c`) are
not checked: Claude shows a note and does not ask. Things the hook cannot read or check make Claude ask: `pip
install -e`, local paths, tarballs, URLs, git URLs, npm aliases, custom registries, and commands it cannot parse.

Custom registries are found in the command's flags, in `NAME=value` settings in front of it or exported earlier
in the same command, in the environment
(npm, pip and uv variables), in `.npmrc` in the session folder and your home folder, and in your pip config. Not
read: an `.npmrc` in a folder the command `cd`s into or in a parent project folder, and uv's `uv.toml` or
`[[tool.uv.index]]` settings.

Set `DOUBLEAGENT_ON_MALICIOUS=deny` in `~/.config/doubleagent/env` to block Malicious installs even when you are
there to answer. A custom `DOUBLEAGENT_HOME` must be set in your shell profile, not in that file.

A check that runs out of time is not cleaned up when the hook exits: its temp folder and its containers and volumes
in the VM stay. `podman --connection doubleagent system prune` clears them.

The packages are real and may be malware. They run on your machine, inside the container, inside the VM. The check
lowers the risk but is not a guarantee: malware can hide during the run, or talk the agents into Safe.

`doubleagent cache clear` forgets the saved verdicts.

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
  install/     install check: command parser, hook, registry downloads, verdict cache, setup
plugin/          Claude Code plugin; its hook runs `doubleagent hook` before each Bash command
.claude-plugin/  marketplace.json: the "doubleagent" marketplace that lists the plugin
lib/llm-compat/  course LLM record/replay library (path dependency)
tests/
```
