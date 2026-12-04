"""Command line interface. Exit codes: 0 passed, 1 findings/drift, 2 usage or I/O."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from ._benchmark import PROFILE_DIGESTS, run_benchmark
from ._core import CheckStatus, SuiteResult, canonical_json, decode_object
from .auth_conformance import AUTH_FAULTS, ReferenceAuthMcpServer, run_auth_conformance
from .extensions_conformance import run_extensions_conformance
from .http_conformance import HTTP_FAULTS, ReferenceHttpMcpServer, run_http_conformance
from .protocol_checks import verify
from .reference_servers import STRESS_FAULTS, ReferenceServer
from .reporters import render_html_scorecard, render_junit_xml, render_sarif_json
from .resources_conformance import check_resources_conformance
from .schema_diff import ServerContractSnapshot, capture_server_snapshot, diff_server_snapshots
from .schemas import PROFILES, write_schema_bundle
from .security_checks import SecurityAuditReport, audit_tool_security, detect_rug_pull
from .stress import StressConfig, StressReport, run_stress_suite
from .tasks_conformance import TasksTrace, check_tasks_conformance
from .transcript import audit_transcript
from .transport import StdioSubprocessTransport


def _read_contract(path: Path) -> ServerContractSnapshot:
    return ServerContractSnapshot.model_validate(decode_object(path.read_bytes()))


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
        if isinstance(result, SecurityAuditReport):
            print(
                f"{result.failures} security findings, snapshot {result.fingerprint}, sha256 {result.digest}"
            )
        else:
            print(
                f"{len(result.findings)} checks, {result.failures} failed, sha256 {result.digest}"
            )
        if isinstance(result, StressReport):
            stats = result.latency_ticks
            print(
                f"{result.delivered} responses, peak in flight {result.peak_in_flight}, "
                f"{result.out_of_order} out of order, {result.backpressure_count} refusals"
            )
            print(
                f"Latency in ticks: p50 {stats.p50}, p95 {stats.p95}, "
                f"p99 {stats.p99}, max {stats.max}"
            )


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
    http = commands.add_parser("check-http")
    http.add_argument("--defect", choices=HTTP_FAULTS)
    auth = commands.add_parser("check-auth")
    auth.add_argument("--server", choices=("compliant", *AUTH_FAULTS), default="compliant")
    for name in ("check-extensions", "check-resources", "check-tasks"):
        trace_parser = commands.add_parser(name)
        trace_parser.add_argument("--trace", required=True, type=Path)
        trace_parser.add_argument("--out", type=Path)
    security = commands.add_parser("audit-security")
    security.add_argument("--snapshot", required=True, type=Path)
    security.add_argument("--baseline", type=Path)
    stress = commands.add_parser("stress")
    stress.add_argument("--defect", choices=STRESS_FAULTS)
    defaults = StressConfig()
    stress.add_argument("--seed", type=int, default=defaults.seed)
    stress.add_argument("--requests", type=int, default=defaults.requests)
    stress.add_argument("--max-in-flight", type=int, default=defaults.max_in_flight)
    for subcommand in (http, stress, auth, security):
        subcommand.add_argument("--json", action="store_true")
    for subcommand in (stdio, http, stress, auth, security):
        for option in ("junit", "sarif", "html"):
            subcommand.add_argument("--" + option, type=Path)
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
    for subcommand in (export, bench, report):
        subcommand.add_argument("--profile", choices=PROFILES, default="1.1.0")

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
            baseline, candidate = _read_contract(args.baseline), _read_contract(args.candidate)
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
            write_schema_bundle(args.out_dir, profile=args.profile)
            return 0
        if args.action in ("check-extensions", "check-resources", "check-tasks"):
            trace = decode_object(args.trace.read_bytes())
            try:
                if args.action == "check-tasks":
                    task_report = check_tasks_conformance(
                        TasksTrace.model_validate(trace), strict=True
                    )
                    document = canonical_json(task_report)
                    passed = task_report.passed
                else:
                    trace_report = (
                        check_resources_conformance(trace)
                        if args.action == "check-resources"
                        else run_extensions_conformance(trace)
                    )
                    document = canonical_json(trace_report.as_document())
                    passed = trace_report.failures == 0
            except ValidationError:
                kind = args.action.removeprefix("check-")
                raise ValueError(f"Invalid {kind} trace structure") from None
            document += "\n"
            if args.out is None:
                sys.stdout.write(document)
            else:
                args.out.write_bytes(document.encode("ascii"))
            return int(not passed)
        if args.action in ("verify-stdio", "check-http", "stress", "check-auth", "audit-security"):
            result: SuiteResult
            if args.action == "check-auth":
                result = run_auth_conformance(ReferenceAuthMcpServer(args.server))
            elif args.action == "audit-security":
                candidate = _read_contract(args.snapshot)
                result = (
                    audit_tool_security(candidate)
                    if args.baseline is None
                    else detect_rug_pull(_read_contract(args.baseline), candidate)
                )
            elif args.action == "check-http":
                result = run_http_conformance(ReferenceHttpMcpServer(args.defect))
            elif args.action == "stress":
                config = StressConfig(
                    seed=args.seed, requests=args.requests, max_in_flight=args.max_in_flight
                )
                result = run_stress_suite(
                    config, ReferenceServer(config.max_in_flight, args.defect)
                )
            else:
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
        benchmark = run_benchmark(profile=args.profile)
        if args.action == "report":
            page = render_html_scorecard(
                benchmark.scorecard(), benchmark_digest=benchmark.digest, charts=benchmark.charts
            )
            args.out.write_bytes(page.encode("utf-8"))
        else:
            if args.json:
                print(canonical_json(benchmark.summary()))
            else:
                for item in benchmark.scenarios:
                    print(f"{'pass' if item.passed else 'fail'} {item.name}")
                print(f"sha256 {benchmark.digest}")
            expected = PROFILE_DIGESTS[args.profile]
            if args.check and benchmark.digest != expected:
                print(f"Benchmark drift. Expected {expected}", file=sys.stderr)
                return 1
        return int(not benchmark.passed)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"mck: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
