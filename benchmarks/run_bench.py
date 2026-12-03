"""Run all ten v1.0.0 release scenarios through the installed CLI entry point."""

import sys

from mcp_conformance_kit.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["benchmark", *sys.argv[1:]]))
