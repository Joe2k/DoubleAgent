<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
  <img src="assets/banner-light.png" width="720" alt="DoubleAgent: your device's secret service">
</picture></p>

DoubleAgent is a Claude Code plugin that sets a trap for malicious npm and PyPI packages.

Before Claude installs a package, we run it in a sandbox made to look like your laptop, with fake SSH keys, fake AWS credentials and a fake internet. `strace` records every file it opens, every program it starts and every server it calls. Three AI agents work through that recording and the source code. If they find malware, Claude stops and shows you the evidence.

<p align="center"><img src="assets/demo.svg" width="680" alt="Example: Claude tries to install ppt-creator and DoubleAgent blocks it"></p>

`ppt-creator` was a real npm package. It tried to send `/etc/passwd` to a stranger's server while it was installing.

## Install

You need a Mac and an [OpenRouter](https://openrouter.ai) API key.

```bash
brew install uv podman
uv tool install git+https://github.com/Joe2k/DoubleAgent
doubleagent setup
```

Then in Claude Code:

```
/plugin marketplace add Joe2k/DoubleAgent
/plugin install install-check@doubleagent
```

If your terminal can't find `doubleagent`, run `uv tool update-shell` and open a new one. After a reboot, start the sandbox again with `podman machine start doubleagent`.

## How it works

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.png">
  <img alt="The package runs in a sandbox with fake credentials and a fake internet while every system call is recorded. AI agents read the evidence and decide if it is malicious or safe." src="assets/architecture-light.png">
</picture></p>

The package runs in a locked-down container, inside a virtual machine that can't see your files. Every key in there is bait. If one turns up at the fake internet, the package is malicious, whatever the agents think.

`ppt-creator` left 16,553 lines of `strace` output. The trace analyst searches them while the code analyst reads the source. Both must quote their evidence, and we check each quote against the real trace and code, because models make things up. The investigator then decides using only the quotes that hold up.

A new package takes about a minute and costs about a cent. After that, the answer is saved.

## Does it work?

Mostly. We ran it three times on 60 malicious and 41 safe samples: npm and PyPI packages, MCP servers and Claude skills.

| | malware caught | safe ones flagged by mistake |
|:--|:-:|:-:|
| DoubleAgent | 89% | 2% |
| one AI agent | 81% | 0% |
| [GuardDog](https://github.com/DataDog/guarddog) | 83% | 90% |

It caught every malicious MCP server (all 7), 94% of PyPI malware and 88% on npm. Skills are harder: it caught 71%, against 13% for one AI agent. The [project site](https://joe2k.github.io/DoubleAgent/) shows what the agents saw and said.

## What to know first

- It misses some malware, especially packages that can tell they're in a sandbox.
- The plugin checks the npm and PyPI packages named in a command, including `npx`, `uvx` and the MCP servers Claude adds with `claude mcp add`. Their dependencies usually run in the sandbox too, but we don't read their source. It doesn't check a plain `npm install`, `npm ci`, `pip install -r`, skills, or MCP servers you add yourself.
- Claude asks you before it installs malware, or anything we couldn't check. If it can't ask, for example because permission prompts are off, malware is blocked and unchecked packages go through with a note.
- If Claude Code can't find `doubleagent`, nothing is checked and you only get a note.
- Parts of the code and the trace go to OpenRouter, on your key.

<details>
<summary>Other commands, and how to uninstall</summary>
<br>

```bash
doubleagent check npm:axios      # check a package yourself
doubleagent cache clear          # forget saved results
doubleagent setup --replace-key  # change your OpenRouter key
```

If you'd rather block malicious packages than be asked, add `DOUBLEAGENT_ON_MALICIOUS=deny` to `~/.config/doubleagent/env`.

To uninstall, run `/plugin uninstall install-check@doubleagent` in Claude Code, then:

```bash
uv tool uninstall doubleagent
podman machine rm -f doubleagent
rm -rf ~/.config/doubleagent ~/.local/state/doubleagent ~/.cache/doubleagent
```

</details>

<details>
<summary>Working on the code</summary>
<br>

```bash
uv sync
cp .env.example .env   # add your OPENROUTER_API_KEY
./check.sh
```

The sandbox tests need an arm64 Linux VM with rootless podman. The drawings are Excalidraw files in `assets/`.

</details>

We made this for CS 686. The license is [MIT](LICENSE), except for the course library in `lib/llm-compat/`.
