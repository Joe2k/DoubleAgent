import argparse
from pathlib import Path

from doubleagent.sandbox import runner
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
    args = parser.parse_args(argv)
    if args.fixtures is not None:
        if not args.fixtures.is_dir():
            parser.error(f"--fixtures: not a directory: {args.fixtures}")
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


if __name__ == "__main__":
    main()
