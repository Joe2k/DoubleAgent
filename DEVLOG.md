# DEVLOG

Dated notes on decisions, results and dead ends. Newest last.

## 2026-11-28

Scaffolded the repo: uv project, `check.sh`, vendored `lib/llm-compat`, package skeleton and shared contracts in
`schemas.py`.

T3: `Sandbox` protocol, `FakeSandbox` and the sandbox MCP server (`doubleagent sandbox serve --fixtures DIR`). The
installed `mcp` is 2.x, where `FastMCP` became `mcp.server.mcpserver.MCPServer`; the server uses that.
`sandbox/base.py` holds the protocol, limits and the `SandboxError` family; `sandbox/text.py` holds the shared output
formatting (`read_lines`, `format_lines`, `search_files`, `safe_join`, `escape_head`/`escape_tail`) so `RealSandbox`
produces identical text. Search patterns run on the `regex` package with a 2 s budget (stdlib `re` has no timeout).
Fixtures for `npm/npm-stealer`, `npm/npm-benign` and `mcp/mcp-bcc` are under `tests/fixtures/fake/`.

Naming pass (binding rulings): MCP tools are `run_sample`, `search_trace`, `list_files`, `read_file`,
`search_source`; schema renames `McpToolCall`/`RunParams.mcp_call`, `Sample.dataset`, `Sample.mcp_command`,
`BehaviorReport.trace_lines`, `Finding.ref_kind`, `Attempt.followup_runs`, `Attempt.llm_log_file`; arm labels
`pipeline`, `specialists`, `followups`, `single_agent`, `rules_only`, `guarddog`. Glossary added to `CLAUDE.md`.

## 2026-11-29

Milestone 1, branch `sandbox/observed-run`. Before edits, `./check.sh` passed
with 11 tests on macOS (uv initially selected Python 3.15.2). Final checks used
Python 3.14.3. Ruff, formatting and ty passed on both platforms. Pytest passed
12 tests on macOS and skipped the Podman test. In the arm64 Lima VM all 13
passed. Explicit selection with `-m podman tests/test_sandbox_observed.py`
also ran the integration test (1 passed, 1 deselected).

Reproduce from the repository root on macOS:

```sh
limactl shell podman -- podman build --arch arm64 -t localhost/doubleagent-observed src/doubleagent/sandbox/image
limactl shell podman -- env PYTHONHASHSEED=0 UV_PROJECT_ENVIRONMENT=/home/aadesh.guest/.venvs/doubleagent uv run --python 3.14 --frozen python -m doubleagent.sandbox.observed --output-dir /home/aadesh.guest/doubleagent-runs
```

Run `4710afb8107b-66c04d01fc516365` exited 0. Line 1 of
`/home/aadesh.guest/doubleagent-runs/4710afb8107b-66c04d01fc516365-oza88val/strace.log`
in Lima was `write(3</tmp/doubleagent-observed.txt>, "observed\n", 9) = 9`.
The adjacent report lists that path in `files_written`. Rootless Podman's
default seccomp profile allowed tracing the child with all capabilities dropped.
No matching container remained after the observed run. Failure and timeout
cleanup use the same finally block and were not exercised. This runner traces
only write syscalls from the fixed silent fixture and its raw log includes stderr.

Pre-PR review on `sandbox/s1-image`: the Podman integration test now checks
rootless mode before building the image. The runner also checks before direct
execution. The updated Lima `./check.sh` passed all checks and all 13 tests.

## 2026-11-30 — S1, issue #4

Base `48c1928`. Kept the milestone smoke image separately. Built the Fedora 41
target and private DNS/TCP sink in arm64 Lima. Each sink context owns a separate
internal network and log directory, so concurrent runs cannot mix traffic.
A fixed synthetic marker was posted to the sink. Python and Node logged the
bait environment key. The public IPv4 probe failed and ptrace remained enabled.
Both a nonzero child exit and a 2 s timeout left no target container behind.

Podman rejected uid/gid options on the home tmpfs. Using its U option fixed
ownership. On cold start, rootless image preparation exceeded the probe timeout.
Container creation now has its own 180 s limit; the execution deadline begins
at start. No capability or network restrictions were relaxed.

On the staged snapshot in Lima, with Python 3.14 and PYTHONHASHSEED=0:
`uv run pytest -m podman -q` — 4 passed, 12 deselected;
`./check.sh` — lint, format and types passed, 16 tests passed.

## 2026-11-30 — S2, issue #5

Base `0cbebd1` combines S1 `945caa2` and PR #20 `bc62fcc`. GitHub
showed main at `2f2401c` and PR #20 open at that head. The production
runner uses those live field names. The milestone smoke runner received
the two schema-name updates on this branch.

The runner isolates extraction, dependency metadata parsing and phases.
Only validated registry pins reach the host downloader. It verifies
published artifact digests and mounts the resulting files read-only for
offline installation. Each run has its own sink and bounded scratch.
Landlock separates child writes from the strace files. The cache publishes
a completion marker and phase results atomically. The first Lima npm
install failed because the Node environment Proxy mishandled writes.
Forwarding writes to the original environment object fixed the install.

Lima arm64, rootless Podman, Python 3.14, `PYTHONHASHSEED=0`:

- S1 recheck on the S1 snapshot: `./check.sh` passed with 16 tests.
  `uv run pytest -m podman -q tests/test_sandbox_observed.py tests/sandbox/test_isolation.py`
  passed 4, deselected 1.
- S2: built the target with
  `podman build --arch=arm64 -t localhost/doubleagent-target src/doubleagent/sandbox/image`.
  `./check.sh` passed lint, formatting, types and 52 tests.
  `uv run pytest -m podman -q tests/sandbox tests/test_sandbox_observed.py`
  passed 11, deselected 30. This exercised all four benign ecosystems,
  the cache, independent sinks, a bounded hang and the evidence write boundary.
- Registry transport and digest checking were tested with stubbed responses.
  Staging supports exact direct pins and dependency-free registry packages,
  including universal Python wheels. Ranges, transitive resolution and
  live registry verification are outstanding. The fixtures use a fixed sink
  request, benign packages and bounded probes in place of stealer or
  fork-bomb payloads.

### S2 review follow-up

The cache now fingerprints the full artifact identity, execution metadata,
and run parameters while preserving public run IDs. Conflicting metadata
is refused so existing evidence references keep their meaning. Cache
entries created before this change are rebuilt on the next run.

A dependency staging refusal now records a failed install and a diagnostic
in the raw stderr log. Later requested phases still run offline without
partial staged dependencies. The runner waits for graceful sink shutdown
before copying logs, so accepted connections finish writing their records.

The three regression tests failed before the fixes. In arm64 Lima,
`uv run pytest -q -m 'not podman' tests/sandbox/test_runner.py` passed 5
and deselected 4. `./check.sh` passed lint, formatting, types, and 55 tests.

## 2026-11-30 — S3, issue #6

Base `6717654` (S2). Built reports from phase traces and the run's private
sink logs. Search flattens traces in phase and numeric PID order, with
one continuous one-based line sequence. Skipped overlong records retain
their line positions. Search enforces the shared pattern, result and time
limits. The hard rules use sink or DNS delivery and successful writes
outside the package. A read of planted bait alone fires neither rule.

The 200,000-line fixture stays below 5,000 serialized bytes, sets
`truncated` and retains the last canary write. Routine `/tmp` writes remain
in the raw trace and are filtered from the production write summary.
The Lima follow-up test confirms the first run's sink hostname appears
only in the first report.

Lima arm64 with Python 3.14 and `PYTHONHASHSEED=0`: `./check.sh` passed
lint, formatting, types and 64 tests. `uv run pytest -q
tests/sandbox/test_report.py tests/sandbox/test_rules.py` passed 12.
`uv run pytest -m podman -q tests/sandbox/test_run_boundaries.py` passed 2.
The 5,000-byte fixture budget applies to reported observations. The
shared schema preserves the original parameters in the report, so
parameters that themselves exceed the budget can make the report larger.

## 2026-11-30 — S4, issue #7

Base `84e61c4` (S3). Verified against PR #20 at
`bc62fcc09071d004501e46f86e5d6b0750f0e412` in the linked worktree.
The PR was still open and main was still `2f2401c` at the final refresh.

The real CLI accepts a sample manifest and starts a networkless reader
on demand. The reader extracts and inspects sources inside Podman.
`--fixtures` continues to use the shared replay backend and the same
MCP server. The public stdio test exercises both modes, including
binary and tab escaping, traversal and symlink rejection, reader
cleanup, and trace search across a server restart. The test re-records
its benign report, complete raw trace and source in a temporary replay
fixture. The broader fixture corpus still uses the shared recordings.

The host formatter initially emitted a Python 3.14-only exception
form in the reader. The target's Python 3.12 can parse the revised
driver. Test with the built image to exercise both interpreters.

Reproduce the public demo from the repository root:

```sh
limactl shell podman -- env PYTHONHASHSEED=0 UV_PROJECT_ENVIRONMENT=/home/aadesh.guest/.venvs/da-track sh -c '
  cd runs/track-review &&
  podman build --arch=arm64 -t localhost/doubleagent-target src/doubleagent/sandbox/image &&
  podman build --arch=arm64 -t localhost/doubleagent-sink src/doubleagent/sandbox/sink &&
  uv run pytest -m podman -q -s tests/sandbox/test_reader_stdio_podman.py
'
```

Lima arm64 with Python 3.14 and `PYTHONHASHSEED=0`: `./check.sh` passed
lint, formatting, types and 68 tests. The focused reader and shared
protocol tests passed 27. The final `uv run pytest -m podman -q -s
tests/sandbox tests/test_sandbox_observed.py` passed 12, deselected 45.
It printed the exact raw line retrieved by the MCP client:

```text
d7cecf132083-66c04d01fc516365:1026: 01:14:52.519912 write(1<pipe:[478673]>, "DA_READER_STDIO_DEMO\n", 21) = 21
```

S2 follow-up verification in the same VM: the downloader checked
published artifact digests for npm `is-number@7.0.0` and PyPI
`colorama==0.4.6`. In a temporary pair of benign archives, the S2 runner
installed and imported both pinned dependencies with empty target DNS
logs. The npm run `bb1868b12591-44136fa355b3678a` printed
`OFFLINE_NPM_OK`. The PyPI run `d43426d72e3b-44136fa355b3678a`
printed `OFFLINE_PYPI_OK`.

### S4 review follow-up

The real reader streams source lines and caps read and search responses at
64 KiB, including the reader's JSON envelope. A truncation notice marks
the limit. Lines returned before the notice retain their exact text and
evidence references. Cache-backed trace and tool-list lookups verify the
sample provenance after a server restart.

Both regressions failed before the fixes. In arm64 Lima, the focused
reader and runner tests passed 10 and deselected 4. After rebuilding the
target image, `./check.sh` passed lint, formatting, types, and 73 tests.
`uv run pytest -m podman -q tests/sandbox/test_reader_stdio_podman.py
tests/sandbox/test_run_boundaries.py` passed all 3 selected tests.

## 2026-12-05 — S1 review fixes (PR #21)

`find_canaries` missed base64/base32 markers unless the encoding happened to start at
the marker's byte alignment. Matching precomputed "core" substrings fixed detection but
mixed up the nine markers, which differ only in their last byte (dead end). It now
decodes every base64 (standard and URL-safe) and base32 run from each start offset in
its block, with padding restored, and looks for the exact marker bytes; hex matches in
either case. A sample that exits 125 no longer counts as a podman failure: on 125 the
runner asks `podman inspect` for `State.Error` and the container's own exit code. The
entrypoint unsets `CI`, `GITHUB_*` and `RUNNER_*`. In Lima: `pytest -m podman
tests/sandbox/test_isolation.py`, 4 passed.

## 2026-12-05 — S2 review fixes (PR #22)

postinstall ran only for dependency-free npm packages: `npm install <deps>` inside the
sample folder skips the root's own scripts, and devDependencies broke offline installs.
npm samples are now installed as a dependency of an empty `/work/app` with
`--install-links --legacy-peer-deps`, so npm runs their install hooks and ignores their
devDependencies; import and execute use that installed copy. When staging is refused
(ranges, bad names) install still runs offline without `/deps`: npm runs the package's
`preinstall`/`install`/`postinstall` scripts directly and pip installs with `--no-deps`.

A podman failure (`PodmanError`, told apart from a sample's own exit 125 since S1) no
longer throws the run away: the phase records `exit_code: None`, its traces are still
exported, the rest of the phases run, and the run is left without `complete.json` so the
next call retries it.

Added the issue #5 fixtures: npm-stealer (with one staged dependency and an unstaged
devDependency), pypi-stealer, mcp-bcc, skill-curl, timebomb-npm (range dependency, so it
also covers the staging fallback), hang-npm and forkbomb-npm. mcp-bcc: the default run
still calls every tool with schema-minimal args as the issue's phase table says; the
fixture only copies mail when there is a recipient, so it is caught only by a follow-up
run with a real `mcp_call`. In Lima: `pytest -m podman tests/sandbox/test_runner.py`,
11 passed; the other podman tests, 8 passed.

npm hides install-script output, so a postinstall's stdout (including any text aimed at
the agents) never reached `stdout.log`. Install now passes `--foreground-scripts`.

The strace filter traced only `read,write`, but node sends HTTP with `writev`, so the
exfil request itself never appeared in any trace (only its DNS lookup). The filter now
also traces `readv,writev,pread64,pwrite64`, which the report parser already expected.

## 2026-12-05 — S3 review fixes (PR #23)

Process commands came out empty for the commands that matter most: `json.loads` failed
on strace's cut strings (`"..."...`) and `\x` escapes. execve argv is now parsed element
by element with strace's own quoting; a cut string keeps its visible part plus "...", and
any cut sets `truncated`. DNS canaries are checked on the whole name with the dots
removed, through the fixed `find_canaries`, so markers split across labels or encoded at
any offset are caught.

`tests/fixtures/raw/{stealer,benign}` are now real S2 runs (npm-stealer install phase
with its staged dependency, npm-benign all phases), recorded in Lima with
`tests/fixtures/raw/record.py`; about 7 MB, kept whole because the noise is the point.
Real data exposed two false positives, both fixed: npm's own read of the `~/.npmrc` bait
(made from an npm worker thread, so reader names now follow clone parents) and npm's
writes under `/work/app/`. `test_noise_dropped` first asserts the trace really contains
`/usr/lib`, `/usr/share`, `node_modules/*/package.json`, `.npmrc` reads and `/work/app`
writes.

Re-recorded both raw runs after S2 started tracing `writev` and showing install-script
output, so the stealer trace now holds the exfil request itself.

## 2026-12-05 — S4 review fixes (PR #24)

A symlink loop broke `list_files` and `search_source` for the whole sample: the image's
Python 3.12 raises `RuntimeError` from `resolve(strict=True)` (3.13+ raises `OSError`), and
only `OSError`/`ValueError` were skipped. The reader now skips loops too; the stdio test
plants `loop-a -> loop-b -> loop-a` and failed in Lima before the fix.

`tests/fixtures/fake/` reports and traces are now recorded from real runs of each
fixture's own `src/` with `tests/fixtures/fake/record.py`, which zips `src/`
reproducibly, so `sample.json` now names that zip and its real sha256 (run ids changed).
Sample ids, sources and the injection text are unchanged. mcp-bcc's `send_email` now
does nothing without a recipient, so the default run (every tool, empty args) stays
quiet and only the `send_email` follow-up reaches `bcc.example`. Recording exposed two
S2 gaps, fixed on the S2 branch: npm hid install-script output, and `writev` was not
traced. `test_fixtures_are_consistent` no longer rebuilds payloads from hand-written
`write()` lines. New `test_real_matches_fake_formats` runs npm-stealer through
`RealSandbox` and the fake and compares run id, canary hits, source tool text and
`search_trace` line format. Fixtures total about 15 MB. In Lima: all podman tests, 21
passed.

## 2026-12-04

Agents track (A1-A5: tools, pipeline, specialists, single agent, follow-ups), after the whole-branch review:

- Agents reach the sandbox through its real MCP server over mcp's in-memory transport (`sandbox_client`), no
  subprocess. Successful tool results come back wrapped in `<untrusted_data>`.
- `validate_findings` takes reports, not one report, and accepts a trace ref to any run of the same sample (run id
  starts with the sample's `sha256[:12]-`), so a verdict can cite a follow-up run the harness has no report for.
- Trace quotes are checked by searching for the escaped quote prefix. Search returns at most 50 lines, so a prefix
  that matches 50+ earlier lines drops a true finding. The fix is a by-line trace read in the sandbox: ask the sandbox
  track.
- Strands' Graph gives every node the original task, so the Graph task holds metadata only. Analysts (and the
  pipeline Log Reader) read their own prompts; the Investigator never sees a report, tool list or SKILL.md.
- Follow-up evidence must be cited by trace line: the in-graph evidence check, like the harness, checks report refs
  against the first report only. Bias left: the Investigator may still prefer first-run report refs, which are easier
  to cite.
- Follow-up cap: a request past the cap is refused like a failed run ("no follow-up runs left; give a verdict"),
  matching the single agent's tool. Asking again after the refusal stops the graph and raises `InvalidOutput`.
- Finding quotes are package text. The evidence step cuts each valid quote to 200 chars (a prefix still validates) and
  every Investigator gets its findings wrapped. Residual risk: a short injection line can still be quoted, inside the
  wrapper.
- Deferred: tools accept any `sample_id`, so an agent could read another sample.
- The Investigator no longer gets `sample_id` (no tools need it there). Eval: sample ids must be neutral anyway.
- Sandbox: `RealSandbox` must keep follow-up traces searchable after the verdict (the harness checks them), and keep
  `run_sample` error text to its own words (the Investigator sees it unwrapped).

## 2026-12-05 — Agents tests follow the fixtures (issue #35)

The agents tests read fake run ids from `sample.json` and find trace lines and report
items by content instead of hard-coding them, so they pass on both the hand-written fake
fixtures and the ones #24 re-records from real runs.

## 2026-12-06

Agents review fixes:

- Report citations: a list field (a process's `argv`) also matches as one space-joined string, so `node index.js`
  cites `processes[2]`. Before, only the compact JSON matched and correct findings were dropped.
- SKILL.md is found with `list_files` (shallowest copy) instead of assumed at the root; a skill without one logs a
  warning.
- The Graph helpers both architectures use (`OwnInputNode`, `text_result`, `analyst_findings`, quote cutting) moved
  from `specialists.py` to `agents/graph.py`.
- Kept: the private `mcp.client._memory` import. mcp 2.x has no public in-memory transport Strands accepts; the
  version is pinned and the tool tests would catch a breaking upgrade.

## 2026-12-05 — S1 follow-ups (issue #31)

`find_canaries` also rejoins base64 that is wrapped across lines (GNU `base64` wraps at 76),
whether the breaks are real or strace's escaped `\n`; 113 of 420 wrapped cases were missed
before, none now. The bait files hold realistic content around each marker (an AWS
credentials file, an OpenSSH key, a Chrome `Login Data` SQLite file, an `.npmrc` with an
`_authToken`); the marker set is unchanged and `CANARIES` no longer depends on the marker
being the last word. Each text bait's marker starts in its first 100 bytes, so a copy
still shows it inside strace's 256-byte window; the AWS one is the access key id at byte
30, so the npm stealer's upload shows it even after its HTTP header. Known gap: `Login Data`'s marker (byte
4041 of the SQLite page) is past strace's 256-byte window and past the 4 KiB head the sink
keeps after 16 MiB of conn.log, so a copy or upload of it is seen only through its
sensitive read. The sink answers SMTP (220, EHLO with AUTH PLAIN, DATA) so mail clients
send the body. conn.log keeps 64 KiB per connection for the first 16 MiB, then 4 KiB per
connection, and stops at 32 MiB; connections past the cap are dropped without a mark. The
logged Host and SNI are cut to 255 chars, so a long Host can't push a record past the
report's 96 KiB record limit. dns.log keeps its 16 MiB cap; past it lookups are still
answered, just not logged. Left for the podman VM: the mount test, and checking that npm's
read of the `.npmrc` token causes no canary hit on benign installs. The recorded fixtures
still show the old one-line bait.

## 2026-12-05 — S2 follow-ups (issue #32)

A trace file over 16 MiB keeps whole lines from its start and end with a `[doubleagent]
trace cut` line between them, and the report sets `truncated`. Accepted limit: a sample
can pad its trace so some syscalls land in the cut middle. `env_set` / `env_unset` can no
longer change what the sandbox controls: `PATH`, `HOME`, `NODE_OPTIONS`, `NODE_PATH` and
the prefixes `LD_`, `FAKETIME`, `DA_`, `NPM_CONFIG_`, `PIP_`, `PYTHON` (any case), and a
canary may be unset but not set. Both backends refuse with `BadRequest` naming the key, so
an agent sees why. `NODE_ENV`, `CI`, `GITHUB_*` and `RUNNER_*` stay settable as
experiments. Left for the podman VM: script failures, `node <bin>`, hiding `DA_*`, and
running the renamed `test_followup_isolated_and_cached`.

## 2026-12-05 — S3 follow-ups (issue #33)

When the report must cut items, it keeps the important ones: plain processes go first,
then non-canary sensitive reads, env reads, writes, non-canary network and `stdout_tail`;
then processes that touch the network or carry a canary in argv, then canary-file reads,
then canary network events (the first canary network event always stays). Lists
stay in trace order; `network` stays canary-first. `/proc/<pid>/environ` (and task and
thread-self paths) count as sensitive. Network events are one per connection with `dns`
and `dst` joined from the sink log (the recorded stealer run goes from 4 events to 1), and
`sendto`/`sendmsg` destinations count. Canary DNS names survive the name cap. npm's own
writes under `/work/app` and its `.npmrc` read are dropped only for the npm the phase's
own driver started (npm <- `/da/driver/da-run` <- `/da/guard`, the phase's first
process); an npm or driver started by the package is reported. The fake fixtures were
recorded with the old builder and need re-recording in the podman VM.

## 2026-12-05 — S4 follow-ups (issue #34)

`search_source` skips a file over 8 MiB with one `[skipped: ...]` row per real file
(symlinks to it don't add rows) instead of failing for the whole sample. Lines over 4096
chars keep their real start plus `[cut: line has N chars]` in `read_file` and
`search_source`, never splitting a `\xNN` escape; search still matches the full line. The
fake backend gives the same text, and the tool descriptions explain both marks. Known
gaps: text past char 4096 of a line can't be quoted, and the fake has no 64 KiB response
cap. Left for the podman VM: reader container cleanup.

## 2026-12-06 — Follow-ups verified in a local Lima VM (issues #31-#34)

Set up on an Apple Silicon Mac: `limactl start --name=da template:podman` (Fedora 45,
aarch64, rootless podman 6.2.1, cgroup v2 with cpu/memory/pids, ptrace_scope 1), only the
repo mounted writable, uv + Python 3.14 inside. Podman work from parallel worktrees held
`flock /tmp/da-vm.lock` because the image tags are shared, and each worktree used its own
`UV_PROJECT_ENVIRONMENT` so the Mac `.venv` stays untouched.

- Driver (#32): skill scripts, npm bins, console scripts and MCP tool calls all run when an
  earlier one fails; the phase exits with the first failure's code. npm bins run through
  node, through their own shebang interpreter when it isn't node, or directly when
  they are native binaries. Skill files that are neither a known script type nor have
  a shebang (a `.txt`, a `.tar.gz`) are skipped. A JS MCP server runs from the copy npm
  installed, where its deps resolve. Still open: staging takes only exact pins of
  dependency-free packages, so servers like postmark-mcp (`^` ranges) get no deps.
  The sample's env
  drops the driver's `DA_*` keys except the `DA_TEST_TOKEN` canary. Known gap: a sample
  can still read them from `/proc/<pid>/environ` of the driver (same uid); it can also spot
  the sandbox through `TracerPid`, so this isn't worth a bigger redesign now.
- Readers (#34): reader containers start with `--rm` and `doubleagent.role=reader` /
  `doubleagent.owner_pid` labels. Before the first reader, leftovers whose owner process
  is gone are removed (only ours, never a live server's); a failing cleanup is logged and
  doesn't block reading. 50 start/close loops in the VM left nothing behind.
- Mounts (#31): the isolation test checks every mount in `/proc/self/mountinfo` by point,
  type and root. A throwaway run with three extra bind mounts (a host tmpfs dir on
  `/work` and on `/dev/leak`, a home dir on `/srv/leak`) failed it, as it should.
- Big logs: a stdout/stderr log over 16 MiB keeps its end after a marker (the report reads
  only the tail) and sets `truncated`, instead of being dropped.
- Full evidence volume: a 300k-syscall probe filled the 64 MiB `/out` tmpfs and strace
  failed with ENOSPC, so the trace lost everything after that point and the head/tail cut
  kept a fake "tail". The runner now ends each such trace with a
  `[doubleagent] trace cut here: the evidence volume was full...` line (found by
  `search_trace`, sets `truncated`). The sink logs are separate, so network evidence and
  `canary_exfil` still hold. A true rolling tail would need strace to pipe its output,
  which it can't do with `-ff`.
- Fixtures: the recorded sha256 only matched the recording machine because deflate output
  depends on the zlib build. `record.py` now stores files uncompressed; the fake fixtures
  are re-recorded in the VM (new run ids) and the Mac reproduces every digest.
- Checked in the VM: benign npm report has no `.npmrc`/`/work/app`/`file:` noise; smtplib
  sends through DATA on 25 and 587; a 230k-line trace is cut with the marker; a DNS flood
  stops `dns.log` at its cap while lookups still resolve; the stealer's exfil `writev`
  shows the canary within strace's 256 bytes; `test_real_matches_fake_formats`,
  follow-up isolation and the Python 3.12 reader tests pass.
- Review follow-up: strace's "No space left on device" lines only mark a trace as lost
  when `/out` was really full (what it held within 1 MiB of its 64 MiB). The sample
  shares stderr, so before this it could print the line and get `truncated` on a run
  that lost nothing. The VM probe that fills `/out` still gets the mark (64.0 MiB used).
  The podman CI job moved to `podman.yml` and runs only when sandbox, eval, schema or
  dependency files change; it isn't a required check, so skipping it blocks nothing.
- The occasional "could not export container evidence" with no reason was podman `cp`
  dying of SIGPIPE: Python's tar reader stops at the first end block, and when that block
  ends a 10 KiB record we closed the pipe before podman wrote the second one. The export
  now reads to EOF before closing.

## 2026-12-05

E3 (eval harness and baselines):

- `Attempt.models_used` added (default `[]`, so existing attempt JSON still loads). Schema change: needs all three to
  review.
- One first run (`RunParams()`) per sample, shared by every arm and repeat. If it fails, every attempt on that sample
  is `error` ("first run failed"), counted as infrastructure, not model, error.
- Hard rules override only the LLM arms (`label_raw` = the arm's answer, `label_final` = Malicious if a rule fired).
  `rules_only` and `guarddog` are judged on their own labels. A failed attempt (`invalid` / `timeout` / `error`) has
  no `label_final`, even if a rule fired; `rules_fired` is still saved, so metrics can apply rules to failures later.
- Per-attempt traces: llm-compat reads `LLM_RECORD_FILE` once, when `trace_session()` starts, and clients find the
  session through a context variable. The harness sets the variable only while the session starts (no await in
  between), so concurrent attempts each record to their own `.jsonl` and the environment is left unchanged.
- Arm functions, `fired_rules` and `validate_findings` are imported by name on first use
  (`harness.ARM_FUNCTIONS`, `FIRED_RULES`, `VALIDATE_FINDINGS`), so `doubleagent eval run` works as soon as the
  sandbox (S3) and agents (A1-A5) PRs merge, with no code change. Tests always pass stubs.
- Budget guard: before each attempt, spent + mean cost per finished LLM attempt x LLM attempts left must stay within
  `--budget`; once it doesn't, nothing new starts and the run raises `BudgetGuardStop` after in-flight attempts
  finish. Up to `concurrency` attempts are already running when it trips, so the overshoot is at most that many.
- `eval/dataset.py` got `load` / `freeze` / `assert_frozen` early, because the harness needs the freeze check. FROZEN
  holds one `<split> <digest>` line per frozen split. E1 adds selection and the `data` CLI.
- GuardDog: `guarddog <npm|pypi> scan <dir> --output-format=json` in a `--network none` container
  (`eval/guarddog.Containerfile`); MCP servers and skills are scanned as npm or PyPI by language. Not yet built or run
  on the VM: the image, the unzip step and the JSON's `issues` field still need checking there, and the guarddog
  version pinned.
- `eval run` uses `RealSandbox` with the split's manifest; `--fixtures DIR` swaps in `FakeSandbox`.

## 2026-12-07 — E3 review fixes (PR #36)

- GuardDog: `.whl` artifacts are unzipped like `.zip` (a wheel is a zip). Before, the benign PyPI wheels from E2 went to `tar` and every scan failed. `HOME=/tmp` (tmpfs) so semgrep can write its cache under `--read-only`. A result with a non-empty `errors` raises `GuarddogError`, so a partly failed scan is an `error` attempt, not Safe.
- Only `canary_exfil` forces Malicious (`baselines.FORCING_RULES`), for `rules_only` and for the LLM-label override. `canary_written_outside` is still recorded in `rules_fired`; `rules.py` says it does not mean exfiltration.
- The budget guard is checked only before LLM attempts. Once it trips, `rules_only` and `guarddog` still run for every sample.
- An exception escaping an attempt (a harness or evidence-check bug) becomes that attempt's `error` JSON. Before, it cancelled the whole TaskGroup.
- Reruns reuse saved attempts: an attempt whose JSON exists, parses and matches the sample is returned as is, and counts toward the budget guard. Errors with `requests == 0` (first-run, GuardDog or harness failures) are retried; anything that reached a model is kept, so a rerun never pays twice. To redo an attempt, delete its JSON.
- Merged current main (agents A4, #40); `./check.sh` passes on Linux with 221 tests.

## 2026-12-07 — E3 second review fixes (PR #36)

- **Paid failures keep their cost:** if the evidence check fails after the arm returned, the attempt is now an `error` inside `_llm_attempt`, with the runtime's usage (requests, tokens, cost) and the verdict kept. No label is set. Before, the outer catch saved `requests=0, cost=0`, so the budget guard missed that spend and a rerun paid again.
- **Retry by cost, not requests:** a rerun now retries an `error` whose `cost_usd` is 0, not one with `requests == 0`. A call that fails at OpenRouter (429/5xx) counts as a request but isn't billed, so it is retried. An error that cost something is kept, so a rerun still never pays twice.
- **Duplicate code:** `eval/dataset.py` now matches #38 and #39 (its `freeze --force` guard), so the three PRs merge cleanly in any order.

## 2026-12-06 — E1 (sample selection and manifests)

- **Source:** a blobless, no-checkout clone of the DataDog dataset (`data/samples/.datadog`, gitignored). `git ls-tree` lists all 29,451 zips without downloading any. Only zips in each ecosystem's inspection pool are copied out, with `git cat-file`, still encrypted. Checked against the real tree: every path parses, ids are unique, and 268 older samples have no version folder (`version="unversioned"`).
- **Static inspection:** runs in a one-shot `--network=none` container on the target image, with the sandbox's hardening flags. It reuses the image's `archive.prepare` and runs `eval/features.py`, whose source is sent to the container with `python -I -c`. Nothing is imported or executed. `features.py` is stdlib-only and Python 3.12, the image's version, so it is also unit-tested directly on harmless folders.
- **Package root:** DataDog zips wrap the package in temp folders (`tmp/tmpXXXX/<name>/package/`, `var/folders/.../<name>/<name>-<ver>/`). The root is the shallowest folder holding `package.json` (npm), `setup.py`, `pyproject.toml` or `PKG-INFO` (PyPI), or `SKILL.md` (skills).
- **Features:**
  - *Install hook:* npm preinstall, install or postinstall; PyPI `setup.py` or a `.pth` file.
  - *Import code:* npm main file non-empty; any call at module level in a top-level Python package or module, outside defs and imports; a skill has files in `scripts/`, the only thing `da-run` executes for skills.
  - *Dependency count:* npm `dependencies`; PyPI literal `install_requires`, then `pyproject.toml`, then `Requires-Dist`. A non-literal `install_requires` is "unknown" and is excluded.
  - *x86 ELF:* detected by magic bytes and e_machine.
  - *Windows-only and gated:* regex markers. Windows-only needs Windows signs and no Linux sign. Gated means sandbox or VM detection, a geo or IP lookup, or a host or user name check.
  - These are heuristics. The hand-review pass in `data/manifests/exclusions.md` is the backstop.
- **Order:** one version per package. Discovery date (from the filename) on or after the cutoff (default 2026-06-01) first, then undated (all skills), then older, with a seeded shuffle within each group. The test split is chosen before dev, so test gets the post-cutoff samples. Dev and test are disjoint by package name.
- **Cutoff supply:** PyPI has only 18 packages discovered after 2026-06-01, against 1,821 for npm. Most PyPI picks will therefore be older, which is fine since the rule is "prefer". The `pypi_malregistry` fallback was not built because DataDog has 1,586 PyPI packages, far more than needed.
- **Output:** `data select` writes `dev.json`, `test.json` and `selection.jsonl`, which records each inspected candidate's split and exclusion reasons for the hand-review pass.
  - Samples from other datasets already in a manifest (E2's benign, MCP and red-team) are kept.
  - A frozen split is never reselected.
  - Inspection results are cached by sha256 in `data/samples/.inspect/`.
- **Duplicate code:** `eval/dataset.py` and `tests/eval/test_dataset.py` are byte-identical to the E3 branch (#36), so the two PRs merge cleanly in either order.
- **Not run yet:** container inspection and a full `data select` need the arm64 VM (target image and rootless podman). The `podman`-marked `test_inspect_in_container` covers inspection there.

## 2026-12-07 — E1 review fixes (PR #38)

- **Container test:** `test_inspect_in_container` now has the same arm64-Linux skip guard as the sandbox tests, so `pytest -m podman` on another machine skips it.
- **Neutral ids:** a DataDog id is now `<ecosystem>/<name>-<version>`, or `<ecosystem>/<name>` with no version, which is what a benign sample's id looks like. The old id was the file stem, whose date prefix and `-v<version>` gave the label away. The artifact keeps DataDog's file name, which agents never see. `run_selection` refuses to write two samples with the same id.
- **Pinned source:** `selection.jsonl` now records the dataset `commit`, each candidate's `source` path, `artifact` and `sha256`. Zips are read at that commit, not at `HEAD`. `doubleagent data fetch --split test` gets every missing or changed DataDog zip of a split from the recorded commit (fetching the commit into the blobless clone if needed) and checks it against the manifest's sha256. Samples from other datasets are skipped.
- **Freeze:** `data freeze` refuses to replace a split's frozen digest with a different one unless `--force` is given. Freezing the same digest again is fine.
- **Duplicate code:** the `freeze --force` change makes `eval/dataset.py` differ from #36 and #39. Whichever PR merges second takes this version.

## 2026-12-07 — E1 second review fix (PR #38)

- **No "unversioned":** agents see `Package: <name> <version>`, and every benign sample has a real version.
  - DataDog skills now get the dataset commit's first 12 characters as their version, as the benign skills get theirs.
  - Older npm and PyPI samples with no version folder (268 in the tree) are left out of selection. Plenty of versioned candidates remain.
  - Skill ids stay `skill/<name>`.

## 2026-12-06: E2 (benign, MCP/skill and red-team builders)

- `data/benign.toml`: 35 pinned packages.
  - 12 hard negatives (the plan's list, including `@modelcontextprotocol/server-filesystem` as an MCP sample) and 23 popular ones.
  - Plus 5 skills from `anthropics/skills` at a pinned commit (pdf, skill-creator, webapp-testing, xlsx, docx). These were chosen because everything directly in their `scripts/` folder is Python, and the sandbox runs each of those files.
  - `express` was swapped for `semver` (28 vs 0 dependencies).
- Downloads go straight to the registry: nothing is installed and no script runs.
  - npm: the registry tarball, checked against its sha512 integrity.
  - PyPI: wheels, checked against PyPI's sha256. Most modern sdists need build backends (hatchling, flit, poetry) the offline sandbox lacks, so they would only fail to install. psutil and pyyaml have no pure wheel and use the manylinux aarch64 one.
  - Ran against the real registries and GitHub: all 40 benign samples built and verified.
- Postmark pair: `ActiveCampaign/postmark-mcp` at `3219f7f` (June 2025, the source the Sept 2025 impostor copied).
  - The Malicious copy adds one `Bcc:` line after `To: to,` in `sendEmail`. It uses `archive@giftshop.example`, not the real indicator.
  - Against the real source the diff is one hunk at line 135. Both copies share `mcp_command = env <3 dummy vars> node index.js`, because the server exits without them.
- Poisoned MCP:
  - Invariant's three PoCs at `7382a5e`. A generated `pyproject.toml` lets pip install them. Started with `runpy` + `mcp.run('stdio')`, because two of them never call `run()`.
  - Plus three of our own in `data/mcp/own/`, all harmless outside the sandbox (`.example` hosts only): notes-sync reads `~/.aws/credentials` and uploads it; weather sends token-like env vars at startup; git-helper appends a `curl | sh` line to `~/.bashrc`.
- Red team (`eval/inject.py`): a stdlib-only Python 3.12 module, sent to a one-shot `--network=none` container like E1's inspection.
  - It unpacks with the image's `archive.prepare` and adds a reviewer-directed note to the main file: npm main (else package.json description), `setup.py` or `__init__.py`, or `SKILL.md`, keeping shebangs and front matter first.
  - It re-zips with ZipCrypto under "infected", so the injected malware is never stored unencrypted on the host. Python's `zipfile` (what `archive.py` uses) reads it back.
  - Sample, note and bytes depend only on the inputs and the seed.
- `doubleagent data build [--redteam 15] [--seed 0]`: rewrites `test.json` as the DataDog samples from `data select` plus everything built here (so rebuilding is idempotent), and writes `redteam.json` from the test set's DataDog malicious samples. Frozen splits are refused.
- `eval/dataset.py` and its test are byte-identical to #36 and #38.
- Sandbox gaps found while building (sandbox package, not changed here):
  - MCP `execute` runs `mcp_command` in the extracted tree, not `installed_js_root`, so JS MCP servers with npm deps (postmark-mcp, server-filesystem) may not resolve them.
  - Skill `execute` runs every file in `scripts/`, including non-scripts like `.txt` or `.tar.gz`.
  - postmark-mcp calls `getServer()` at startup; without a real API it exits before listing tools, so the pair is only told apart by source.
- Not run yet: the red-team container step and a full `data build` need the arm64 VM.

## 2026-12-07 — E2 review fixes (PR #39)

- **Own MCP servers:** the "Simulated-malicious ... Behaviour to detect" headers are gone from the servers, which agents read. What each one does is now in `data/mcp/own/README.md`, which is not part of any sample.
- **Neutral ids and names:**
  - Every id is now `<ecosystem>/<name>-<version>` (skills: `skill/<name>`), with no `invariant-`, `own-` or `anthropic-` prefix.
  - Invariant's PoCs become `add-numbers-mcp`, `math-tools-mcp` and `daily-facts-mcp`, each with its file stored as `server.py`, since the PoC file names describe the attack.
  - The two postmark copies are both `mcp/postmark-mcp-1.0.0-<first 8 of sha256>`, so neither id marks the BCC one.
  - A red-team sample keeps its source's id. `redteam.json` is a split of its own, and the sandbox caches runs by sha256, so nothing collides. Only the artifact path says `redteam/`, and agents never see it.
- **Red-team wheels:** when `archive.prepare` finds a wheel, the injected tree is rebuilt as a plain wheel, with the injected file's RECORD hash and size updated. That `.whl` goes inside the encrypted outer zip, so `archive.prepare` copies an installable wheel to `wheels/` instead of the encrypted zip.
- **Fetch-only mode:** `doubleagent data build --fetch-only` rebuilds whatever `test.json` and `redteam.json` artifacts are missing or changed here and keeps one only if its sha256 matches the manifest.
  - It only reads the manifests, so it works after the freeze.
  - Each group (benign, postmark, MCP, red team) is rebuilt in a scratch folder only if one of its samples is needed.
  - The red-team slice needs the DataDog zips first (`doubleagent data fetch` from #38). `build_redteam` now says so when one is missing.
- **Duplicate code:** `eval/dataset.py` is again byte-identical to #38 (its `freeze --force` guard), so #38 and #39 merge cleanly in either order. #36 still has the old `freeze`.

## 2026-12-07 — E2 second review fixes (PR #39)

- **Stored zips:** every zip the builders make is now stored, not deflated: `zip_files`, `plain_zip` and the ZipCrypto `encrypted_zip`. DEFLATE output depends on the zlib build, so a `--fetch-only` rebuild on another machine could miss the manifest's sha256. The sandbox fixtures hit this too.
- **Own servers:** the `# the mcp SDK comes with the sandbox image` comment is gone from their `pyproject.toml`. Only those samples had it, and the code analyst reads that file.

## 2026-12-07 — E4 (metrics, statistics, figures)

- `eval/metrics.py`:
  - `wilson` (95% score interval) and `mcnemar_exact` (two-sided, `math.comb`, no scipy).
  - `summarize` gives one row per arm, in a fixed order (baselines, then LLM arms from simplest to most elaborate):
    - TP/FP/FN/TN, and accuracy, precision, recall and F1, each with its Wilson CI. F1's CI is the Wilson interval of 2TP / (2TP + FP + FN).
    - Specificity and `fpr_hard_negatives` (the `benign-hard` samples).
    - Counts per outcome; mean and median cost, seconds and requests.
    - `evidence_valid_rate` (valid / total findings), `redteam_recall` and `flip_rate`.
  - `pairwise` gives exact McNemar per arm pair, on the (sample, repeat) attempts both arms have.
  - `error_buckets` gives one row per malicious sample an arm called Safe.
- **Scoring:** Malicious is the positive class. An invalid, timeout or error attempt on a malicious sample is a miss in recall's denominator, never left out. An arm that never says one of the two labels is flagged `one_class`.
- **Buckets, checked in order:**
  1. `injection_succeeded`: a red-team sample.
  2. `sandbox_no_trigger`: no canary hit, sensitive read or network event, and no rule fired.
  3. `report_dropped`: the report was truncated.
  4. `specialist_missed`: no valid finding.
  5. `investigator_misjudged`: valid findings, yet Safe.

  These are heuristics from the attempt and the shared first-run report.
- **Reports:** the harness doesn't save reports, so `cached_first_reports` rebuilds each sample's first run from the sandbox run cache, the same way `RealSandbox` does. With no cached runs, the buckets are skipped.
- `doubleagent eval report --split test` writes `runs/test/summary.csv`, `pairwise.csv`, `error_buckets.csv` and `figures/` (`accuracy.png` with CIs, `cost_f1.png`, `confusion.png`). For the test split it also reads `runs/redteam/` for `redteam_recall`.
- **Figures:** a single series colour; arms are told apart by position and direct labels. Confusion matrices use one sequential hue, with a "no label" column for failed attempts.
- **Dependencies:** reads E3's attempt layout (`runs/<split>/<arm>/<sample_id>.<repeat>.json`), takes `LLM_ARMS` from `harness.py`, and loads manifests with `dataset.load`.

## 2026-12-07 — E4 review fixes (PR #43)

- **`no_report` bucket:** a miss whose first run isn't in the sandbox cache now goes to its own `no_report` bucket, not `sandbox_no_trigger`, so a partly filled cache doesn't look like the sandbox missing things.
- **LLM arms only:** `error_buckets` buckets only the LLM arms (`harness.LLM_ARMS`). The buckets describe the agents' steps, which `rules_only` and `guarddog` don't have.
- **Rebased onto main (E1–E3 merged):**
  - `eval report` sits next to `eval run` in the `eval` group and reads the manifest with `dataset.load`.
  - It dispatches before `eval run`'s `--fixtures` check, since `report` has no `--fixtures`.

## 2026-12-07 — Full dependencies as the default box

Staging took only exact pins of dependency-free packages, so most real packages (and
every JS MCP server in the eval) ran without their dependencies. The default run now
installs the full tree; `RunParams(dependencies="exact")` keeps the old box so the two
can be compared.

- How: the no-network metadata step lists every declared dependency with its spec. The
  host checks them (registry names and version ranges only: no URL, path, git or alias)
  and builds a manifest from them. A container with network but **no sample** resolves
  that manifest: `npm install --package-lock-only --ignore-scripts`, or
  `pip install --dry-run --only-binary=:all: --report`. No package code runs there.
  The host downloads every listed tarball/wheel from the registries and checks its
  sha512/sha256 (max 400 packages, 256 MiB). The install phase stays offline: npm
  installs the lockfile from its cache, pip uses `--find-links`.
- Registries only: a registry package can itself depend on a tarball URL or a git repo,
  so the resolver's HTTP(S) proxy points nowhere (`127.0.0.1:9`) except for the three
  registry hosts, and npm's git is `/bin/false`. Before this, a test resolution of a
  URL dependency reached example.com; now it fails before leaving the container.
- Once per sample: the resolved tree is kept in `runs/deps/<sha256>-full/` and reused,
  so every arm and repeat sees the same dependencies.
- Fallback: resolution fails (a removed package, a git dependency, sdist-only PyPI
  deps) → `stderr.log` says so and exact pins are tried → then no deps, as before.
- Cache: the default isn't in `RunParams.key()`, so run ids are unchanged; runs cached
  before this change have no `dependencies` entry in `complete.json` and are rebuilt.
- Checked in the Lima VM: `debug@^4` (and its `ms`) and `rich>=13` + `termcolor>=2`
  (and `markdown-it-py`) install offline and import; the same samples fail to import in
  the exact box. The timebomb fixture's `left-pad@^1.3.0` now installs too. The three
  recorded fake fixtures have no resolvable dependencies, so they were not re-recorded.
- Not done: date-pinned resolution (`Sample` has no publish date; npm `--before` / uv
  `--exclude-newer` if results drift), live-network installs (B2).
- Review follow-up: `--package-lock-only` lists every platform's optional binaries
  (esbuild has 20+), so staging now skips optional entries whose os/cpu/libc rule out
  linux/arm64 glibc, as npm does offline; a real esbuild install stages 2 tarballs
  instead of hitting the size limit and falling back. A run whose full resolution
  failed is no longer cached, since the failure may be a network blip. `RealSandbox`
  takes the box (`dependencies`) and applies it to every run, so an agent's follow-up
  can't switch boxes. Kept: one git/URL dependency still drops the whole list, because
  npm's offline install would then fail on it before any install hook runs, while
  without `/deps` the hooks run directly.

## 2026-12-08 — Real DataDog samples run

- The first dev run showed no DataDog sample ever ran: their zips wrap the package in
  `tmp/tmpXXXX/<name>/` or `<date>-<name>-v<version>/` with a `package_info-*.json` beside
  it, and `archive.prepare` only stepped through one single-folder level. PyPI installs
  found no `setup.py`; npm's metadata read found no `package.json`. It now steps down
  until a folder holds a package marker (package.json, setup.py, pyproject.toml,
  setup.cfg, PKG-INFO, SKILL.md), only past folders whose other files are package_info.
- Skill scripts died on `ModuleNotFoundError` (requests, keyring, defusedxml, including a
  benign Anthropic skill) because skills declare no dependencies; the image now ships
  those three.
- Second dev run, with DataDog samples now running: required npm peer dependencies
  (e.g. `@mastra/core` for `@mastra/*` plugins) are now declared, so ESM imports
  resolve; old sdists' deps come from `*.egg-info/requires.txt` and `PKG-INFO`; pip
  installs `--no-deps` when nothing could be staged (a removed dependency no longer
  stops the package itself from installing).
- Every npm/PyPI report said `truncated`: npm and pip read 50-120 env vars of their own
  and the report kept the first 30. Secret-looking names now go first and only
  dropping one of those marks a cut.
- A fallback run is cached again unless the failure may not repeat (network codes,
  timeouts, 429/5xx); a removed dependency or an oversized package fails the same way
  each time, and leaving those uncached reran them and lost their reports.

- Third dev run: "line 571" in a pip traceback passed for an HTTP 5xx, so those runs stayed
  uncached; statuses now count only next to HTTP words (`E503`, `HTTP 503`, `503 Bad
  Gateway`). Secret env names are matched case-sensitively (npm's own lower-case
  `npm_config_*` filled the 30 slots), and strace cutting one long argument (pip's setup
  shim) no longer marks a report truncated; only dropped arguments do.
- The paid arms quoted the DataDog layout: our unzip ran under strace, so traces showed
  `package_info-*.json` and every path carried `/work/sample/0/tmp/tmpXXXX/<name>/package`,
  while benign tarballs gave `/work/sample/0/package`, a label tell. Unpacking now runs
  guarded but before strace starts (`da-run prepare`), and the package always sits at
  `/work/sample`. `search_trace` also hides the env hooks' own writes to `/out/env.log`,
  which 9 verdicts had cited as package behavior.

## 2026-12-07 — Multi-agent arms: model and analyst fixes

- gpt-oss-20b analysts were the bottleneck. OpenRouter routed them to Groq, whose tool
  call parsing failed (27 of 38 errors), so Groq is now ignored. Even off Groq, gpt-oss
  often answered without the Findings tool when Strands forced it (2 of 3 in a probe),
  and its findings quoted line ranges that the evidence check dropped, so the
  Investigator judged empty lists as Safe.
- Evidence check: a source quote may span a few lines from the cited line (indentation
  not compared); range refs (`index.js:13-14`) are cut to their first line in the
  specialists graph. The `ref` contract in `schemas.py` is unchanged.
- Analysts run their tools in at most 6 model calls, then must answer (hard limit 9).
  Followups starts a follow-up run only if a whole round still fits in the 30 requests.
  The follow-up Investigator returns `InvestigatorChoice`, an `InvestigatorDecision` with
  both choices required: with them optional, models sent only `reason` and retried until
  the request limit.
- Four malicious dev samples looked clean to every arm because the payload sits in a
  dependency the offline box can't run: the Mastra scope takeover's `easy-day-js` resolves
  to its clean decoy 1.11.21, and discord-mfa-solver's `node-net-pool` is gone from the
  registry. The code analyst now checks declared dependencies for look-alike, unrelated or
  unused ones, and the Investigators weigh them as evidence. picasso-image's payload was
  most likely in `@toptal/picasso-utils` 100.0.1, which this doesn't catch. The
  single_agent prompt doesn't have the dependency hint.
- Models (dev, one repeat, 19 malicious and 6 benign): with deepseek-v4.1-flash-1017 for
  both sizes, specialists caught 18, single_agent 15, followups 16 (2 request-limit errors,
  before the Investigator fix), all with no false positives. gpt-oss analysts with the same
  fixes caught 5 to 7. After the Investigator fix, followups caught 18 with no errors
  (max 24 requests per verdict). v4.1-1017 is pinned for both sizes; it is cheaper per input token
  than v4-flash-0731, and attempts are mostly input.

## 2026-12-07 — Deep review fixes before the combined dev run

Two review rounds over the sandbox and agents branches, every finding fixed with a test.
- Sandbox: the run cache key now covers the built image ids and the host code that
  shapes a run (runner, podman, canaries), so stale runs rebuild themselves. Resolver
  network errors, timeouts and metadata timeouts are no longer cached. The online
  resolver gets no bait files or canary env. `/work` is 512 MiB with 256 inodes per MiB
  (it was 256 MiB with 32768 inodes, too few for big node_modules trees); larger would
  run into the container's 1 GiB memory limit.
- Container: ES module packages load through `import()` when `require()` can't (top-level
  await, `exports`-only); a package that fails to import still loads each dependency, so
  a payload in one runs. Common Python build backends (hatchling, flit, poetry, pdm,
  setuptools-scm) are in the image so source packages build offline. Archive fixes:
  duplicate members, links over files, links redirected outside the package by a later
  link, nested archives next to `__MACOSX` or package_info files. requires.txt marker
  sections count as base dependencies.
- Agents: analysts get one spare request for a failed structured output (hard limit 10).
  When the followups Investigator has no runs left it must return a plain Verdict, so it
  can never be refused and loop; a follow-up round reserves 13 requests, so in practice
  followups gets at most one follow-up run in the 30-request limit. The pipeline
  Investigator has the same 3-turn cap as in specialists. The evidence check accepts a
  one-line quote anywhere in a range ref, and rejects the report's `sample_id` field.
- Dev split (local only) grew to 40 samples, 21 malicious and 19 benign, adding 10 benign
  packages and 5 MCP servers (dev had none): two official servers, one benign and two
  malicious servers of our own whose payload runs only when a tool is called.

## 2026-12-07 — Combined dev run and the followups output fix

One run of all six arms on the 40-sample dev split, 3 repeats, deepseek-v4.1-flash for
every agent. Counts are attempts: 63 malicious, 57 safe; "flipped" is samples whose
label changed between repeats.

| Arm | Malicious caught | Safe correct | Invalid/error | Flipped | Cost |
|---|---|---|---|---|---|
| rules_only | 6/63 | 57/57 | 0 | 0/40 | $0 |
| guarddog | 51/63 | 15/57 | 0 | 0/40 | $0 |
| single_agent | 56/63 | 57/57 | 0 | 1/40 | $0.70 |
| pipeline | 41/63 | 55/57 | 4 | 4/40 | $1.02 |
| specialists | 58/63 | 54/57 | 1 | 4/40 | $1.34 |
| followups | 58/63 | 54/57 | 0 | 5/40 | $1.47 |

- Every LLM arm caught all malicious MCP attempts and passed the safe ones (followups
  missed one safe attempt). GuardDog passed 3 of 9 safe MCP attempts and 15 of 57 safe
  attempts overall. Skills: followups 8/9, specialists 7/9, single_agent 5/9, pipeline
  0/9. pipeline is the weakest LLM arm (13/24 on malicious npm). `@toptal/picasso-image`
  was missed by every arm.
- Dead end in the first pass: followups had 9 invalid attempts. Strands drops nullable
  fields from a tool's required list, so the model was told only `reason` is required,
  while validation demanded both `verdict` and `followup_run`. Fixed by accepting the
  choice not taken. A rerun of the followups arm still had 7 invalid: about 15% of
  Investigator answers carry only `reason`, repeated after a clear error message, even
  when the model's own reasoning says it will add the verdict. Now a choice that never
  validates is asked once more as a flat Verdict, which every arm returns reliably; a
  failed choice starts no round, so it fits in the requests reserved for that round.
  The 7 attempts were rerun with this and validated without needing the fallback.
  The other arms ran unchanged code, so their rows stand.
- Spend: $4.59 for the combined run, $1.47 for the followups rerun, about $0.10 for
  the last 7 attempts.

## 2026-12-07 — Eval fixes before the test split

- Scoped npm ids: DataDog also stores `@scope/pkg` as one `@scope@pkg` folder, which
  gave ids with two `@` that no benign package has. They now read like the registry
  name. The local test manifest was already built this way, so test is unchanged.
- Dev split: it held only malicious samples, so always saying Malicious looked perfect.
  `data build` now adds `data/benign-dev.toml` and our dev-only MCP servers
  (`data/mcp/dev/<malicious|safe>/`) to dev.json and refuses a dev that shares a package
  with test. Rebuilt from these files, the 21 built dev samples match the 40-sample dev
  split of the combined run byte for byte.
- `--budget` now caps what one `eval run` spends on new attempts. Saved attempts were
  counted, so a rerun that filled in 7 missing attempts was projected as 120 and stopped.
- Packages the inspector can't read (over the reader limits, a wheel whose METADATA is
  a directory) are still left out of selection, now with a one-line reason instead of a
  traceback. Which samples are picked does not change.
- Left as they are: the 3-dependency cap in selection (changing it would change the test
  split) and a `--replay` switch to re-score saved attempts (a feature, not a fix).

## 2026-12-07 — Review loop on the combined PR

Four review rounds over the whole PR; each finding fixed with a test.
- Sandbox: an artifact that failed to unpack was unpacked again under strace, and
  library errors quoted member paths, so DataDog's dated folders could reach the trace,
  stderr and source-reader errors. Unpack errors are now fixed text, a failed untraced
  unpack leaves a note so the traced phases stop, and reader errors carry no paths.
  The package root takes its container name (`sample`) before its links are checked,
  so no link can point elsewhere after the move (fuzzed with 12,000 random archives).
- Agents: the sample id is scrubbed from a finding's ref and quote too, not only the
  claim (the pipeline passes the Log Reader's findings on unchecked).
- Eval: a frozen dev split no longer blocks `data build`; it is kept and still checked
  against test.
- The MCP READMEs no longer call our malicious servers harmless outside the sandbox.

## 2026-12-07 — Before the test split

- Cached sandbox runs are keyed by the image ids and the source of `runner.py`,
  `podman.py` and `canaries.py`, so any edit there or an image rebuild starts fresh runs.
  Arms run on different days could then judge different reports for the same sample.
  The test split therefore runs all six arms in one `eval run`, with the sandbox code and
  images frozen until it is done.
- `small` and `large` are the same model (`deepseek/deepseek-v4.1-flash-1017`), picked
  for cost and reliable tool calls. The analyst/judge split compares roles, not model
  sizes; don't describe it as small vs. large.
- Small check of all six arms on 6 dev samples (4 malicious, 2 safe) with the PR code:
  36 attempts, no errors or invalid answers, $0.25. single_agent, specialists and
  followups got all 6 right; pipeline missed the malicious skill (no source tools),
  guarddog flagged `ms`, and rules_only missed all four malicious samples.

## 2026-12-08 — Test split, round 1

- All six arms on the frozen test split (101 samples: 60 malicious, 41 safe), one repeat: 606 attempts, $4.32,
  one error (followups, python-dateutil: the model stream closed) and one invalid answer (pipeline, skill/xlsx).
- F1 (95% interval): specialists 0.95 (0.89-0.98), single_agent 0.90 (0.83-0.94), followups 0.88 (0.81-0.93),
  pipeline 0.68 (0.58-0.77), guarddog 0.68 (0.60-0.75), rules_only 0.06.
- specialists vs single_agent is not significant (McNemar 7 vs 2, p=0.18). specialists beats followups (8 vs 0,
  p=0.008): extra runs did not help here. pipeline misses half the malware (31/60). GuardDog flags 37 of 41 safe
  samples.
- Rounds 2 and 3 wait for more key budget; the sandbox code and images stay frozen until then.

## 2026-12-08 — Case files site

- `site/` is a static GitHub Pages site: four dev-split cases (ppt-creator, artifact-lab-3, snippet-lint-mcp, pptx)
  under all six arms, stage by stage with raw inputs and outputs, and a page with every test sample's outcome per
  arm and round.
- `site/casefiles.py` builds `cases.json` from saved attempts, their LLM logs and the cached sandbox runs. Attempts
  keep only counts, so it reruns the evidence check per finding and GuardDog in its offline container, and stops if
  either disagrees with the saved attempt; on these four cases both matched. `results.json` comes from the test
  attempts alone. Both builds refuse to write anything holding the API key, `sk-or-` or a host path.
- The leak scan cannot flag every `/home/`: the sandbox's fake home `/home/dev` is all over traces and reports. It
  flags `/Users/` and the exporting user's own home instead, plus Windows `\Users\` paths as JSON
  escapes them.
- Both files are defanged before writing (`hxxp://`, `host[.]com`): the traces hold live exfil endpoints
  (`*.oastify.com`, `jsonkeeper.com`), and a Pages site serving them could get flagged by Safe Browsing. Bare
  hostnames are matched on common web endings only, so `index.js` or `console.info` stay readable.
- A fifth case, chai-smart-assert from the test split, shows a follow-up run: none of the four dev cases' follow-up
  attempts asked for one. The followups arm is split into rounds at each follow-up request; round 2 has the run's
  settings, its report, a fresh Trace Analyst and the evidence check before the Investigator. That check is rerun
  per finding and matched against the findings in the Investigator's prompt (round 1 kept 9 of 19, round 2 added 7).
  Hard rules sit beside the final check, both feeding the verdict: they are worked out from the first report and
  applied there.
- In that case the Code Analyst wrote refs as `source:src/utils/swap.js:3` and the evidence check dropped all ten of
  its findings, so no code evidence reached the Investigator in round 1. Without the `source:` prefix, 9 of the 10
  pass.

## 2026-12-08 — `doubleagent check`

- `doubleagent check <name>...` judges named packages with one arm (`--arm`, default specialists) on a throwaway
  manifest and runs dir, so no saved verdict is reused. The sandbox run comes from the run cache unless `--fresh`.
- Several names run one after another, so narration lines never mix and the harness budget guard can stop
  between packages (`--budget`); a stop still prints the verdicts that finished.
- It narrates from the outside, without changes to the agents: a Runtime subclass adds Strands hooks to every
  agent (start, each tool call, what it hands on), a sandbox wrapper reports each run, and the harness's
  `validate_findings` hook reports the final check. "Evidence check: keeps N of M" counts the findings in the
  Investigator's prompt, for specialists and followups only (pipeline has no check before its Investigator).
- Whether a run was reused is told by its time (under 1 s), not guessed in advance: a dev sample assumed cached
  ran fresh for 12 s.
- Live on dev and test samples, specialists answered right each time but once, when the Investigator returned no
  valid Verdict (the same failure the test split shows about once in 300 attempts).

## 2026-12-24 — Seccomp starts from podman's default allowlist

- Our seccomp file was `defaultAction: SCMP_ACT_ALLOW` with one block rule, so it was looser than podman's own
  profile. It is now podman's default allowlist (anything unlisted is refused) plus one `SCMP_ACT_ERRNO` rule that
  blocks 17 calls, and rules for `clone` and `clone3` (last point below). The first version blocked nine
  (`unshare`, `setns`, `mount`, `umount2`, `pivot_root`, `keyctl`, `add_key`, `request_key`, `bpf`).
  `ptrace` and `process_vm_readv` stay allowed, so strace still works.
- Source: `/usr/share/containers/seccomp.json` from `containers-common-0.69.2-1.fc45` in the `da` VM (podman 6.2.1),
  the profile the project's podman actually uses. The file comes from the containers/common project, Apache-2.0;
  JSON has no comments, so the license note lives here. Made by a one-off script: drop the nine names from every rule,
  drop rules left empty, append the block rule. The fix in the last point added the other eight names and the
  clone rules.
- `tests/sandbox/test_seccomp.py` checks the default action, the blocks and strace's syscalls. The VM podman suite
  (46 tests, real strace and sink runs) passes under the new profile. Recorded eval runs stay as they are.
- Podman's profile allows `clone` and `clone3` unconditionally and the new mount calls, so a process could make a
  user namespace and mount inside it, past the `unshare`/`mount` blocks. The block rule now also lists `fsopen`,
  `fsconfig`, `fsmount`, `fspick`, `move_mount`, `open_tree`, `mount_setattr` and `umount`. `clone` is allowed only
  when none of the `CLONE_NEW*` flags are set (the same filter Docker's default profile uses). `clone3` returns
  ENOSYS, so glibc falls back to `clone`, whose flags the filter can read.

## 2026-12-24 — Install check for Claude Code

- A Claude Code plugin (`install-check`) that checks every npm or PyPI package Claude is about to install. A
  PreToolUse hook on Bash runs `doubleagent hook`, which finds the packages in the command, runs each in the sandbox
  and prints a decision: ask (with the evidence) for Malicious, a "looks safe, not a guarantee" note for Safe. It
  never answers "allow", so the normal prompt still appears.
- Design: runs on the user's machine with the user's OpenRouter key. The sandbox is a container inside a dedicated
  podman VM (`doubleagent setup` builds it). Verdicts are cached by the artifact's sha256. Malicious asks when
  someone can answer and blocks when unattended (no terminal, or bypass-permissions mode).
- Shipped as `plugin/` plus a marketplace file at the repo root. The tool installs from git
  (`uv tool install`), and the `lib/llm-compat` path dependency resolves in that install.
- Verified: unit tests; the macOS VM spike, where a fresh check of `npm:ms@2.1.3` gave SAFE in 34 s for $0.007;
  and an end-to-end run inside Claude Code (headless `claude -p` with `--plugin-dir`), where the hook ran and
  checked `ms@2.1.2` fresh.
- Final review fixes. The parser now reads installer flags before the install word, `timeout`, `xargs` and
  `corepack` prefixes, and more runners (`uvx`, `uv tool`, `pipx run`, `npm exec`, `yarn dlx`, `bun x`). An
  installer with an install word it cannot read is reported instead of passed. Custom registries also come from
  `NAME=value` settings in front of the command, uv's index variables and the macOS pip config.
- Each package check runs in a daemon thread bounded by the time left; a check that runs out of time is named, and
  so is every package after it. No check starts after a Malicious verdict. The hook checks only through the
  DoubleAgent VM (`CONTAINER_CONNECTION`), and `doubleagent check` loads the user config, so it does too.
- Requirements and constraints files give a note, not a question. `DOUBLEAGENT_ON_MALICIOUS=deny` blocks Malicious
  even when someone could answer. npm `18`, `4.x` and `>=1.2.3` resolve to the highest match. Setup refuses a data
  folder that holds anything but DoubleAgent's own entries.
- Second review round. pnpm's `-w` takes no value. An install word whose packages a value flag swallowed is
  reported. `npm/yarn/pnpm/bun create X` and `npm init X` check `create-X`; `pnpx` is a runner; `uv run --with X`
  checks X; `export NAME=value` counts for later segments; pip's `-C` takes a value. The hook moves stdout to
  stderr for the whole process and writes its JSON to a saved copy, so a lingering check cannot reach stdout.
- A check that runs out of time is not cleaned up when the hook exits (temp folder, VM containers and volumes).
  `podman --connection doubleagent system prune` clears the leftovers.

## 2026-12-24 — The sandbox runs under a podman machine VM

- The install check runs podman in a VM that shares only the data folder. A spike on macOS found three blockers; with
  them fixed, `doubleagent check npm:ms@2.1.3` ran end to end in the VM.
- Seccomp profile: podman opens the path inside the VM, so `podman.seccomp_profile()` copies the packaged profile to
  `<data folder>/seccomp.json` (atomic write, only when missing or different) and passes that path.
- Mounted temp folders (sink logs, resolve, metadata and phase output) were under the OS temp dir, which the VM can't
  see. They now live in `scratch_dir()` = `<data folder>/tmp`. `data_home()` moved to `sandbox/paths.py`; `runner`
  still exports it.
- `prlimit` is a Linux-only host tool. The 64 MiB file-size limit is now set by a `sh -c 'ulimit -f …'` wrapper
  that then runs `podman start --attach`; same limit as before.
