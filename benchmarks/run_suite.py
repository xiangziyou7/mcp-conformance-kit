"""Run the release suite and optionally compare its full canonical summary with the golden file."""

import argparse
from pathlib import Path

from mcp_conformance_kit import canonical_json
from mcp_conformance_kit._benchmark import RELEASE_SHA256, run_benchmark


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    suite = run_benchmark(profile="1.2.0")
    summary = canonical_json(suite.summary()) + "\n"
    if args.check:
        expected = Path(__file__).with_name("expected_results.json").read_bytes()
        if expected != summary.encode("ascii") or suite.digest != RELEASE_SHA256:
            print("Release benchmark differs from the pinned results")
            return 1
    print(summary, end="")
    return int(not suite.passed)


if __name__ == "__main__":
    raise SystemExit(main())
