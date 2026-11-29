import argparse


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="doubleagent")
    parser.parse_args(argv)
