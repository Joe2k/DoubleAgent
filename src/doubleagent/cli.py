import argparse
from pathlib import Path

from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.sandbox.server import make_server


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="doubleagent")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sandbox = sub.add_parser("sandbox").add_subparsers(
        dest="sandbox_cmd", required=True
    )
    serve = sandbox.add_parser("serve", help="run the sandbox MCP server over stdio")
    # TODO(S4): make --fixtures optional once RealSandbox exists.
    serve.add_argument(
        "--fixtures",
        type=Path,
        required=True,
        metavar="DIR",
        help="serve recorded runs from this fixtures directory (FakeSandbox)",
    )
    args = parser.parse_args(argv)
    if not args.fixtures.is_dir():
        parser.error(f"--fixtures: not a directory: {args.fixtures}")

    make_server(FakeSandbox(args.fixtures)).run("stdio")


if __name__ == "__main__":
    main()
