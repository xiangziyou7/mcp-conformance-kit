"""Run the installed release benchmark through its CLI entry point."""

import sys

from mcp_conformance_kit.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["benchmark", *sys.argv[1:]]))
