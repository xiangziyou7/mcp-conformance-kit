"""Command line interface. Exit codes: 0 passed, 1 findings/drift, 2 usage or I/O."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from ._benchmark import EXPECTED_SHA256, run_benchmark
from ._core import CheckStatus, SuiteResult, canonical_json, decode_object
from .protocol_checks import verify
from .reporters import render_html_scorecard, render_junit_xml, render_sarif_json
from .schema_diff import ServerContractSnapshot, capture_server_snapshot, diff_server_snapshots
from .schemas import write_schema_bundle
from .transcript import audit_transcript
from .transport import StdioSubprocessTransport


def _show(result: SuiteResult, as_json: bool) -> None:
    if as_json:
        print(
            canonical_json(
                {
                    "sha256": result.digest,
                    "failures": result.failures,
                    **result.model_dump(mode="json"),
                }
            )
        )
    else:
        for row in result.findings:
            if row.status != CheckStatus.PASS:
                print(f"{row.status.value} {row.rule} [{row.subject}] {row.message}")
        print(f"{len(result.findings)} checks, {result.failures} failed, sha256 {result.digest}")


def main(argv: Sequence[str] | None = None) -> int:
    tokens = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="mck", allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    stdio = commands.add_parser("verify-stdio", allow_abbrev=False)
    stdio.add_argument(
        "--cmd", required=True, metavar="ARG...", help="local executable and its arguments"
    )
    stdio.add_argument("--json", action="store_true")
    stdio.add_argument(
        "--relaxed-lifecycle", action="store_true", help="omit pre-initialization probe"
    )
    for option in ("junit", "sarif", "html"):
        stdio.add_argument("--" + option, type=Path)
    replay = commands.add_parser("verify-transcript")
    replay.add_argument("--input", required=True, type=Path)
    replay.add_argument("--json", action="store_true")
    bench = commands.add_parser("benchmark")
    bench.add_argument("--check", action="store_true")
    bench.add_argument("--json", action="store_true")
    report = commands.add_parser("report")
    report.add_argument("--from-benchmark", required=True, action="store_true")
    report.add_argument("--out", required=True, type=Path)
    snapshot = commands.add_parser("snapshot-stdio", allow_abbrev=False)
    snapshot.add_argument("--cmd", required=True, metavar="ARG...")
    snapshot.add_argument("--out", required=True, type=Path)
    diff = commands.add_parser("diff-contracts")
    diff.add_argument("--baseline", required=True, type=Path)
    diff.add_argument("--candidate", required=True, type=Path)
    diff.add_argument("--fail-on-breaking", action="store_true")
    diff.add_argument("--json", action="store_true")
    export = commands.add_parser("export-schemas")
    export.add_argument("--out-dir", required=True, type=Path)

    command: list[str] = []
    if tokens and tokens[0] in ("verify-stdio", "snapshot-stdio") and "--cmd" in tokens:
        start = tokens.index("--cmd") + 1
        options = {"--junit", "--sarif", "--html", "--json", "--relaxed-lifecycle"}
        if tokens[0] == "snapshot-stdio":
            options = {"--out"}
        literal = tokens[start : start + 1] == ["--"]
        end = (
            len(tokens)
            if literal
            else next(
                (i for i in range(start, len(tokens)) if tokens[i].split("=")[0] in options),
                len(tokens),
            )
        )
        command = tokens[start + int(literal) : end]
        if not command:
            parser.error("--cmd requires a local executable")
        tokens[start:end] = ["COMMAND"]
    args = parser.parse_args(tokens)
    try:
        if args.action == "snapshot-stdio":
            with StdioSubprocessTransport(command) as transport:
                contract = capture_server_snapshot(transport)
            args.out.write_bytes((canonical_json(contract) + "\n").encode("ascii"))
            print(f"sha256 {contract.fingerprint}")
            return 0
        if args.action == "diff-contracts":
            baseline, candidate = (
                ServerContractSnapshot.model_validate(decode_object(path.read_bytes()))
                for path in (args.baseline, args.candidate)
            )
            changes = diff_server_snapshots(baseline, candidate)
            if args.json:
                print(canonical_json(changes))
            else:
                for change in changes.changes:
                    label = "breaking" if change.breaking else "non-breaking"
                    print(f"{label} {change.path} {change.description}")
                print(f"{len(changes.changes)} changes")
            return int(args.fail_on_breaking and changes.has_breaking)
        if args.action == "export-schemas":
            write_schema_bundle(args.out_dir)
            return 0
        if args.action == "verify-stdio":
            if not command:
                parser.error("use --cmd followed by a command argument vector")
            with StdioSubprocessTransport(command) as transport:
                result = verify(transport, strict_lifecycle=not args.relaxed_lifecycle)
            for path, render in (
                (args.junit, render_junit_xml),
                (args.sarif, render_sarif_json),
                (args.html, render_html_scorecard),
            ):
                if path is not None:
                    path.write_bytes(render(result).encode("utf-8"))
            _show(result, args.json)
            return int(result.failures > 0)
        if args.action == "verify-transcript":
            result = audit_transcript(args.input)
            _show(result, args.json)
            return int(result.failures > 0)
        benchmark = run_benchmark()
        if args.action == "report":
            page = render_html_scorecard(benchmark.scorecard(), benchmark_digest=benchmark.digest)
            args.out.write_bytes(page.encode("utf-8"))
        else:
            if args.json:
                scenarios = benchmark.model_dump(mode="json")["scenarios"]
                print(
                    canonical_json(
                        {
                            "sha256": benchmark.digest,
                            "scenarios": scenarios[:6],
                            "extended_scenarios": scenarios[6:],
                        }
                    )
                )
            else:
                for item in benchmark.scenarios:
                    print(f"{'pass' if item.passed else 'fail'} {item.name}")
                print(f"sha256 {benchmark.digest}")
            if args.check and benchmark.digest != EXPECTED_SHA256:
                print(f"Benchmark drift. Expected {EXPECTED_SHA256}", file=sys.stderr)
                return 1
        return int(not benchmark.passed)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"mck: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
