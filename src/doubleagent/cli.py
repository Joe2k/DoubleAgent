import argparse
import asyncio
import os
from contextlib import ExitStack
from pathlib import Path

from doubleagent.sandbox import runner
from doubleagent.sandbox.base import Sandbox
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.sandbox.real import RealSandbox
from doubleagent.sandbox.server import make_server
from doubleagent.schemas import Manifest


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

    evaluate = sub.add_parser("eval").add_subparsers(dest="eval_cmd", required=True)
    run = evaluate.add_parser("run", help="run arms on a split, one JSON per attempt")
    run.add_argument("--split", required=True, choices=["dev", "test", "redteam"])
    run.add_argument(
        "--arms", required=True, help="comma-separated, e.g. rules_only,pipeline"
    )
    run.add_argument("--repeats", type=int, default=1)
    run.add_argument("--concurrency", type=int, default=4)
    run.add_argument(
        "--budget", type=float, default=0.0, help="USD cap for LLM arms (required)"
    )
    run.add_argument(
        "--fixtures",
        type=Path,
        metavar="DIR",
        help="replay recorded runs from this fixtures directory (FakeSandbox) "
        "instead of running samples in Podman",
    )

    args = parser.parse_args(argv)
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


if __name__ == "__main__":
    main()
