import argparse
import asyncio
import os
import subprocess
import sys
from contextlib import ExitStack
from datetime import date
from pathlib import Path

from doubleagent.runtime import load_env_files
from doubleagent.sandbox import runner
from doubleagent.sandbox.base import Sandbox
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.sandbox.real import RealSandbox
from doubleagent.sandbox.server import make_server
from doubleagent.schemas import Manifest, Sample


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="doubleagent")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sandbox = sub.add_parser("sandbox").add_subparsers(
        dest="sandbox_cmd", required=True
    )
    serve = sandbox.add_parser("serve", help="run the sandbox MCP server over stdio")
    mode = serve.add_mutually_exclusive_group()
    mode.add_argument(
        "--fixtures",
        type=Path,
        metavar="DIR",
        help="serve recorded runs from this fixtures directory (FakeSandbox)",
    )
    mode.add_argument(
        "--manifest", type=Path, help="sample manifest for the real backend"
    )
    serve.add_argument("--samples-root", type=Path, default=runner.SAMPLES)
    serve.add_argument("--runs-root", type=Path, default=runner.RUNS)

    check = sub.add_parser(
        "check", help="judge named packages live with one arm and print each verdict"
    )
    check.add_argument(
        "names",
        nargs="+",
        help="names, ids or registry packages, e.g. ppt-creator npm:axios@1.7.9",
    )
    check.add_argument(
        "--arm",
        default="specialists",
        choices=["single_agent", "pipeline", "specialists", "followups"],
    )
    check.add_argument("--budget", type=float, default=0.5, help="USD cap")
    check.add_argument(
        "--fresh",
        action="store_true",
        help="run the sandbox again instead of using the recorded run",
    )

    sub.add_parser(
        "hook",
        help="Claude Code PreToolUse hook: read an event on stdin, check installs",
    )

    setup = sub.add_parser(
        "setup", help="one-time setup: podman VM, image and OpenRouter key"
    )
    setup.add_argument(
        "--skip-test",
        action="store_true",
        help="do not check a test package at the end",
    )
    setup.add_argument(
        "--replace-key", action="store_true", help="ask for a new OpenRouter key"
    )

    saved = sub.add_parser("cache").add_subparsers(dest="cache_cmd", required=True)
    saved.add_parser("clear", help="remove every saved package verdict")

    evaluate = sub.add_parser("eval").add_subparsers(dest="eval_cmd", required=True)
    run = evaluate.add_parser("run", help="run arms on a split, one JSON per attempt")
    run.add_argument("--split", required=True, choices=["dev", "test", "redteam"])
    run.add_argument(
        "--arms", required=True, help="comma-separated, e.g. rules_only,pipeline"
    )
    run.add_argument("--repeats", type=int, default=1)
    run.add_argument("--concurrency", type=int, default=4)
    run.add_argument(
        "--budget",
        type=float,
        default=0.0,
        help="USD cap for new LLM attempts in this run (required); saved attempts are reused for free",
    )
    run.add_argument(
        "--fixtures",
        type=Path,
        metavar="DIR",
        help="replay recorded runs from this fixtures directory (FakeSandbox) "
        "instead of running samples in Podman",
    )
    report = evaluate.add_parser(
        "report", help="write summary.csv, pairwise.csv and figures for a split"
    )
    report.add_argument("--split", default="test", choices=["dev", "test", "redteam"])
    report.add_argument("--runs-dir", type=Path, default=Path("runs"))
    report.add_argument("--manifest-dir", type=Path, default=Path("data/manifests"))
    report.add_argument(
        "--sandbox-runs",
        type=Path,
        default=runner.RUNS,
        help="sandbox run cache, for error buckets (skipped if no run is cached)",
    )

    data = sub.add_parser("data").add_subparsers(dest="data_cmd", required=True)
    select = data.add_parser(
        "select", help="choose DataDog samples into dev.json and test.json"
    )
    select.add_argument("--seed", type=int, default=0)
    select.add_argument(
        "--cutoff",
        type=date.fromisoformat,
        default=None,
        help="prefer samples discovered on or after this date (YYYY-MM-DD)",
    )
    select.add_argument("--test", type=_sizes, default="npm=23,pypi=22,skill=8")
    select.add_argument("--dev", type=_sizes, default="npm=8,pypi=8,skill=4")
    freeze = data.add_parser("freeze", help="record a split's digest in FROZEN")
    freeze.add_argument("--split", default="test", choices=["dev", "test", "redteam"])
    freeze.add_argument(
        "--force", action="store_true", help="replace a different frozen digest"
    )
    fetch = data.add_parser(
        "fetch", help="get a split's missing DataDog zips and check their sha256"
    )
    fetch.add_argument("--split", default="test", choices=["dev", "test", "redteam"])
    build = data.add_parser(
        "build",
        help="fetch benign, MCP and skill samples into test.json and dev.json; write redteam.json",
    )
    build.add_argument("--redteam", type=int, default=15, metavar="N")
    build.add_argument("--seed", type=int, default=0)
    build.add_argument(
        "--fetch-only",
        action="store_true",
        help="rebuild missing artifacts from the manifests and check their sha256",
    )

    args = parser.parse_args(argv)
    if args.cmd == "check" and os.environ.get("PYTHONHASHSEED") != "0":
        # Python only reads it at startup, so start this same command again. This comes
        # before the .env files, which can set it too late to count.
        os.environ["PYTHONHASHSEED"] = "0"
        os.execv(sys.executable, sys.orig_argv)
    if args.cmd != "setup":
        # The user config holds CONTAINER_CONNECTION and DOUBLEAGENT_ARCH. Setup writes
        # it, and loading it first would keep an old key over the one it just saved.
        load_env_files()
    if args.cmd == "data":
        _data(parser, args)
        return
    if args.cmd == "check":
        _check(parser, args)
        return
    if args.cmd == "hook":
        from doubleagent.install import hook

        hook.main()
        return
    if args.cmd == "setup":
        from doubleagent.install import setup as setup_command

        raise SystemExit(
            setup_command.setup(replace_key=args.replace_key, skip_test=args.skip_test)
        )
    if args.cmd == "cache":
        _cache_clear()
        return
    if args.cmd == "eval" and args.eval_cmd == "report":
        _eval_report(parser, args)
        return
    if args.fixtures is not None and not args.fixtures.is_dir():
        parser.error(f"--fixtures: not a directory: {args.fixtures}")
    if args.cmd == "eval":
        _eval_run(parser, args)
        return
    if args.fixtures is not None:
        make_server(FakeSandbox(args.fixtures)).run("stdio")
        return

    manifest_path = args.manifest or Path("data/manifests/dev.json")
    try:
        manifest = Manifest.model_validate_json(manifest_path.read_bytes())
    except (ValueError, OSError) as exc:
        parser.error(f"--manifest: {manifest_path}: {exc}")
    samples = {sample.id: sample for sample in manifest.samples}
    if len(samples) != len(manifest.samples):
        parser.error("--manifest: duplicate sample id")
    runner.SAMPLES = args.samples_root.resolve()
    runner.RUNS = args.runs_root.resolve()
    runner.DEPS = runner.RUNS.parent / "deps"
    with RealSandbox(samples) as backend:
        make_server(backend).run("stdio")


def _eval_run(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    from doubleagent.eval import dataset, harness

    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    if set(arms) & set(harness.LLM_ARMS) and os.environ.get("PYTHONHASHSEED") != "0":
        parser.error(
            "LLM arms need PYTHONHASHSEED=0 set before Python starts: "
            "PYTHONHASHSEED=0 uv run doubleagent eval run ..."
        )
    try:
        with ExitStack() as stack:
            if args.fixtures is not None:
                sandbox: Sandbox = FakeSandbox(args.fixtures)
            else:
                manifest = dataset.load(args.split)
                samples = {s.id: s for s in manifest.samples}
                sandbox = stack.enter_context(RealSandbox(samples))
            attempts = asyncio.run(
                harness.run(
                    args.split,
                    arms,
                    args.repeats,
                    args.concurrency,
                    budget_usd=args.budget,
                    sandbox=sandbox,
                )
            )
    except harness.BudgetGuardStop as e:
        raise SystemExit(str(e)) from e
    except (ValueError, dataset.NotFrozen, OSError) as e:
        parser.error(str(e))
    by_outcome: dict[str, int] = {}
    for a in attempts:
        by_outcome[a.outcome] = by_outcome.get(a.outcome, 0) + 1
    cost = sum(a.cost_usd for a in attempts)
    print(f"{len(attempts)} attempts, ${cost:.2f}: {by_outcome}")


def _check(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    from doubleagent import check
    from doubleagent.install import registry

    try:
        check.run(args.names, args.arm, args.budget, args.fresh)
    except (ValueError, registry.NotFound, registry.Unsupported) as e:
        parser.error(str(e))


def _cache_clear() -> None:
    from doubleagent.install import cache

    count = cache.clear(cache.home())
    print(f"Removed {count} saved verdict{'' if count == 1 else 's'}.")


def _eval_report(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    from doubleagent.eval import dataset, metrics

    try:
        manifest = dataset.load(args.split, args.manifest_dir)
    except (ValueError, OSError) as e:
        parser.error(f"{args.split}: {e}")
    samples: dict[str, Sample] = {s.id: s for s in manifest.samples}
    reports = metrics.cached_first_reports(samples.values(), args.sandbox_runs)
    try:
        tables = metrics.report(
            args.split,
            samples=samples,
            runs_dir=args.runs_dir,
            reports=reports or None,
        )
    except (OSError, ValueError) as e:
        parser.error(str(e))
    out = args.runs_dir / args.split
    print(tables["summary"])
    print(f"wrote {out}/summary.csv, pairwise.csv and figures/")
    if "error_buckets" not in tables:
        print("no cached sandbox runs: error buckets skipped")


def _sizes(text: str) -> dict[str, int]:
    """`npm=8,pypi=8,skill=4` -> {"npm": 8, ...}."""
    out = {}
    for part in filter(None, (p.strip() for p in text.split(","))):
        ecosystem, _, n = part.partition("=")
        if ecosystem not in ("npm", "pypi", "skill") or not n.isdigit():
            raise argparse.ArgumentTypeError(f"expected ecosystem=n, got {part!r}")
        out[ecosystem] = int(n)
    return out


def _data(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    from doubleagent.eval import dataset, select

    if args.data_cmd == "build":
        _data_build(parser, args)
        return
    if args.data_cmd == "freeze":
        try:
            digest = dataset.freeze(args.split, force=args.force)
        except (OSError, ValueError) as e:
            parser.error(str(e))
        print(f"{args.split} frozen: {digest}")
        return
    if args.data_cmd == "fetch":
        try:
            got = select.fetch_split(args.split)
        except (OSError, ValueError, subprocess.CalledProcessError) as e:
            parser.error(str(e))
        print(f"{args.split}: fetched {len(got)} zips")
        return
    try:
        manifests = select.run_selection(
            {"test": args.test, "dev": args.dev},
            seed=args.seed,
            cutoff=args.cutoff or select.DEFAULT_CUTOFF,
        )
    except ValueError as e:
        parser.error(str(e))
    for split, manifest in manifests.items():
        print(f"{split}: {len(manifest.samples)} samples")


def _data_build(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    from doubleagent.eval import builders

    if args.fetch_only:
        try:
            got = builders.fetch_built()
        except (ValueError, OSError, builders.BuildError) as e:
            parser.error(str(e))
        print(f"fetched {len(got)} artifacts")
        return
    try:
        manifests = builders.build_manifests(redteam=args.redteam, seed=args.seed)
    except (ValueError, OSError, builders.BuildError) as e:
        parser.error(str(e))
    for split, manifest in manifests.items():
        print(f"{split}: {len(manifest.samples)} samples")


if __name__ == "__main__":
    main()
