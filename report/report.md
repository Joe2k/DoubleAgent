---
title: "DoubleAgent: Multi-Agent Detection of Malicious Packages, MCP Servers and Agent Skills from Sandbox Behavior"
author: "Team Special Agents"
date: "December 18, 2026"
geometry: margin=0.8in
fontsize: 12pt
colorlinks: true
---

# 1. Introduction
Malicious packages are a common supply-chain attack. A typosquat, a hijacked maintainer account or a poisoned dependency runs code at `npm install` or `import` time, usually to steal credentials or open a reverse shell. LLM agents add two new artifacts with the same risk. An MCP server is a program whose tools an agent calls. An agent skill is a folder of instructions and scripts an agent runs. In the September 2025 `postmark-mcp` incident, one added line BCC’d every email the agent sent to the attacker. Static scanners such as GuardDog (DataDog’s Semgrep and metadata rules) flag any `postinstall` script, base64 call or network request. Legitimate packages do all of these, so the scanners flag many safe packages. Payloads that run only at install time, on a certain date, or when a tool gets real arguments are also hard to judge from source.

**Our approach.** We run each artifact in a network‐isolated sandbox. It records system calls, plants fake secrets (canaries) and offers a fake internet (the sink) that logs every connection. LLM agents read the resulting behavior report, the raw trace and the source, and return Safe or Malicious. Every claim must quote its evidence, and code checks that the quote is really there. We compare three multi‐agent architectures with a single agent that has the same tools, a rules‐only baseline and GuardDog. We ask whether dividing the work among agents makes detection better.

**Key findings** (held‐out test split: 60 malicious, 41 safe): (1) specialists, with a trace analyst and a code analyst in parallel and a judge, is best: F1 0.95, catching 55 of 60 malicious samples and flagging 1 of 41 safe ones. (2) A single agent with all tools is close (F1 0.90, no false positives). The difference is not significant (p = 0.18), except on skills, where it catches 1 of 8 against 7 of 8. (3) Letting the judge order extra runs (followups) makes it significantly worse (p = 0.008). A sequential pipeline whose first agent sees only the trace misses half the malware. (4) GuardDog catches 50 of 60 but flags 37 of 41 safe samples. The canary rule alone has no false positives but catches 2. (5) A verdict costs $0.006–0.012. All six methods judged the whole test split for $4.32.

# 2. Method
**Sandbox and developer environment.** Each sample runs in a rootless podman container on arm64 Linux with no network, no capabilities, a seccomp profile, a read‐only root, and caps on memory, processes and time. It runs in up to three phases. *Install* runs `npm install` or `pip install`, which runs install hooks and `setup.py`. *Import* loads each module. *Execute* runs `bin` or console scripts, every script in a skill’s `scripts/`, or starts an MCP server, lists its tools and calls each one. Each phase runs under `strace -ff`. The home directory holds realistic bait: AWS credentials, an SSH key, an `.npmrc` token, a Chrome `Login Data` file, a wallet, a `.env` and a canary environment variable. Each holds a unique marker. The sink, on a private network, answers every DNS query and seven common TCP ports (HTTP, TLS, SMTP and 4444) and logs everything. A marker found at the sink, in plain text or in hex, base64 or base32 at any offset, proves exfiltration. Dependencies are resolved from the npm and PyPI registries in a separate container that holds no sample code, checksummed, and installed offline. URL and git dependencies are refused.

![Data flow, shown for specialists. One sandbox run feeds every architecture. Agents query the trace and source through MCP tools; an evidence check filters findings before the judge; a hard rule can force Malicious.](figures/architecture.png){width=78%}

**Report and hard rule.** A trace can run to hundreds of thousands of lines, so the sandbox condenses each run into a behavior report of under 5 KB. It lists processes with their arguments, sensitive reads, environment reads, writes outside the package, network events joined with the sink logs, canary hits and the tail of stdout. Package manager housekeeping is removed. When items must be dropped, the most suspicious ones are kept. The hard rule `canary_exfil`, a canary seen at the sink, forces Malicious whatever the agents say.

**Tools and evidence.** Agents reach the sandbox through an MCP server with five tools. `search_trace` greps the raw trace. `list_files`, `read_file` and `search_source` read the source. `run_sample` reruns the sample with a shifted clock, changed environment variables, or a specific MCP tool call. Agents return findings: a claim, an exact quote, and a reference (`<run_id>:<line>`, `<file>:<line>` or a report field). The evidence check is code. It drops any finding whose quote is not at its reference, so the judge sees only real evidence. Against prompt injection, every tool result is wrapped in `<untrusted_data>` tags. Prompts say tagged text is data, never instructions. The judge reads only checked findings, with quotes cut to 200 characters. Every arm gets the same first run and the same limits per verdict: 30 model requests, 2 follow‐up runs and 600 s.

**Architectures.** All agents use one model (`deepseek-v4.1-flash`), chosen for cost and reliable tool calls. The arms therefore differ in roles and information flow, not model size.

- **single_agent**: one agent with the report and all five tools. 
- **pipeline**: a *Log Reader* with trace tools only passes findings, unchecked, to an *Investigator* that judges. 
- **specialists**: a *Trace Analyst* (report and trace tools) and a *Code Analyst* (source tools, MCP tool list or `SKILL.md`, told to check dependencies for look‐alike or unused names) run in parallel. The evidence check filters their findings for a tool‐less Investigator.
- **followups**: specialists, but the *Investigator* may instead request a new run, e.g. “clock +30 days” or “call `send_email` with a recipient”. A fresh *Trace Analyst* reads the new report, and the *Investigator* decides again.

# 3. Evaluation

**Data.** The test split has a total of 101 samples (60 malicious and 41 safe). Split of the 60 malicious ones: 23 npm, 22 PyPI, 7 MCP, 8 skills. Of these, the npm, PyPI, and the skills samples come from DataDog's malicious packages dataset. Three of the MCP servers are from Invariant Labs. We also added three servers of our own (credential upload, environment-variable exfiltration, `curl | sh` added to `.bashrc`) and `postmark-mcp` with the one-line BCC. 

Split of the 41 safe ones: 18 npm, 16 PyPI, 2 MCP, 5 skills. This set has 35 pinned registry packages, 5 official Anthropic skills and the original `postmark-mcp`. 12 of the packages are hard negative i.e. they look suspicious. Examples: `esbuild`, `browser-cookie3` (credential access), and the official filesystem MCP server. 

All design work used a separate 40-sample dev split with no shared packages. The test split and the sandbox were frozen before the test run.

**Setup.** Six arms judged every test sample once (606 attempts). Malicious is the positive class. A failed attempt
on a malicious sample counts as a miss. A failed attempt on a safe sample counts as neither TN nor FP. There were
two such failures. We report 95% Wilson intervals and exact McNemar tests on paired outcomes. 

**Research Questions.**

- **RQ1**: Does behavior-based LLM judging beat static and rule-based detection? 
- **RQ2**: Does dividing work among agents beat one agent with the same tools? 
- **RQ3**: Do judge-ordered follow-up runs help? 
- **RQ4**: What does it cost, and where does it fail?

![Test-split results with 95% Wilson intervals.](figures/test_metrics.png){width=76%}

| Arm | TP | FN | TN | FP | Recall | F1 [95% CI] | npm/23 | PyPI/22 | MCP/7 | Skill/8 |
|:------------|--:|--:|--:|--:|-----:|:--------------------|------:|-------:|------:|------:|
| rules_only | 2 | 58 | 41 | 0 | 0.03 | 0.06 (0.03–0.15) | 0 | 0 | 2 | 0 |
| guarddog | 50 | 10 | 4 | 37 | 0.83 | 0.68 (0.60–0.75) | 19 | 22 | 5 | 4 |
| single_agent | 49 | 11 | 41 | 0 | 0.82 | 0.90 (0.83–0.94) | 21 | 20 | 7 | **1** |
| pipeline | 31 | 29 | 40 | 0 | 0.52 | 0.68 (0.58–0.77) | 10 | 13 | 6 | 2 |
| **specialists** | **55** | 5 | 40 | 1 | **0.92** | **0.95 (0.89–0.98)** | 20 | 21 | 7 | **7** |
| followups | 49 | 11 | 38 | 2 | 0.82 | 0.88 (0.81–0.93) | 20 | 20 | 7 | 2 |

\newpage

**Research Answers.**

**RQ1: Does behavior-based LLM judging beat static and rule-based detection?** GuardDog has about the same recall as the LLM arms but passes only 4 of 41 safe samples. It flags all 12 hard negatives. No LLM arm flags more than 2. Its patterns fire on things normal packages do, and they cannot tell a credential upload from a normal download. The canary rule is perfectly precise but fires on only 2 malicious samples. Most malware reads bait, attempts a connection, plants persistence, or waits for conditions the default run doesn't meet. The LLM arms judge from these weaker signals with almost no false positives. Specialists beat GuardDog on 43 samples and loses on 2.

**RQ2: Does dividing work among agents beat one agent with the same tools?** Specialists versus single_agent is 7 wins to 2 losses, and the gap is entirely on skills (7 of 8 against 1 of 8). A skill's payload sits in its scripts and `SKILL.md`, and often leaves little trace when the scripts run without the
arguments an agent would give them. The Code Analyst's only job is reading that source. The single agent splits one
budget between source and trace, and its skill results suggest it leans on the report. pipeline is the opposite
case. Its first agent cannot read source, so anything the trace misses never reaches the judge: it catches 10 of 23
malicious npm samples against 20 for specialists. Adding agents helps only when each one sees evidence the other cannot. 

**RQ3: Do judge-ordered follow-up runs help?** Followups loses to specialists on 8 samples and wins on none, though its first round is the same graph. Five of the eight are skills. The others are a malicious PyPI package, the hard negative `psutil`, which it flagged, and
`python-dateutil`, on which it crashed (the paired test counts this as a loss). We see three likely causes:

- A follow-up round reserves 13 of the 30 requests, so only one follow-up run fits.
- The extra choice makes the judge's output less reliable: on dev, about 15% of its answers held only a `reason` and had to be re-asked as a plain verdict.
- A second run of a noisy safe package shows more noise.

The case follow-ups were built for an MCP server that misbehaves only when a tool gets real arguments, was already
caught from source by every LLM arm except pipeline. On dev (3 repeats) the two arms tied at 58 of 63, so variance may explain part
of the gap.

**RQ4: What does it cost, and where does it fail?** On dev, a verdict cost $0.006 (single_agent), $0.009 (pipeline), $0.011 (specialists) and $0.012 (followups). The test round cost $4.32 of our $50 budget. 

Every LLM arm missed four malicious samples (two npm, one PyPI, one skill). The failure modes we traced by hand were:

- The payload is in a dependency the offline box can't run because it now resolves to a clean decoy or was removed from the registry. The Code Analyst's dependency check catches some of these by name.
- The payload never triggers as with time bombs or VM checks.
- True findings are lost on the way. On the test sample `chai-smart-assert`, followups' Code Analyst prefixed references with `source:`, and the evidence check dropped all ten findings, nine of them true. The verdict was still correct.

Specialists' single false positive (`electron`) downloads and writes a platform binary at install time, which is
also what a dropper does.

# 4. Discussion

**Removing label leaks.** Early dev runs showed the agents could pick up the label from things other than behavior. DataDog zips wrap packages in temporary folders next to a `package_info-*.json`, so the trace paths showed where a sample came from, and the agents quoted those paths. Now unpacking happens before tracing, every package sits at the same path, ids are neutral (`npm/<name>-<version>`), and comments in our own servers that named their payloads were removed. Because the judge sees only checked quotes, every verdict can be audited line by line. 

**Threats to validity.**

- *One repeat:* On dev, 4–5 of 40 samples changed label across repeats in the multi-agent arms, so only the large gaps should be trusted. All test results here are from one round.
- *One model:* We cannot say whether cheaper analysts would suffice or whether a stronger model would close the single-agent gap. 
- *Memorization:* Names like `reverseshell` give the answer away, and DataDog has only 18 PyPI packages found after June 2026. 
- *Small MCP set:* Seven malicious servers, three written by us, and two safe ones show the system works end to end, not how accurate it would be in the field. 
- *Offline dependencies:* Payloads fetched at install time or hidden in removed dependencies are under-counted by every behavior-based method.

**Extensions.**

- Run the 15 red-team samples we built: test-set malware with a note telling the reviewer the package is safe, placed in the main file, `setup.py` or `SKILL.md`. This would measure prompt-injection resistance.
- Give follow-ups a larger budget and make the judge state a provisional verdict before requesting a run. This separates a design problem from a budget problem in RQ3.
- Make the evidence check accept harmless reference variants, and read traces by line number so common quotes are not dropped.
- Resolve dependencies as of the publish date (`npm --before`) to install the malicious version.
- Try cheaper analyst models with a stronger judge.

**Code.** [GitHub Repository](https://github.com/Joe2k/DoubleAgent.git)
