"""Portable release gates. All observations in the digest are semantic."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from pydantic import Field

from ._core import (
    CheckStatus,
    ConformanceFinding,
    ConformanceModel,
    SuiteResult,
    canonical_json,
    sha256_canonical,
)
from .auth_conformance import AUTH_FAULTS, ReferenceAuthMcpServer, run_auth_conformance
from .extensions_conformance import (
    EXTENSION_FAULTS,
    reference_extensions_trace,
    run_extensions_conformance,
)
from .http_conformance import ReferenceHttpMcpServer, run_http_conformance
from .protocol_checks import verify
from .reference_servers import (
    FAULT_MATRIX,
    STDIO_DEFECTS,
    STRESS_FAULTS,
    CompliantReferenceServer,
    FaultyReferenceServer,
    ReferenceServer,
)
from .reporters import (
    AUTH_PANEL,
    SECURITY_PANEL,
    render_html_scorecard,
    render_junit_xml,
    render_sarif_json,
)
from .resources_conformance import (
    RESOURCE_FAULTS,
    check_resources_conformance,
    reference_resources_trace,
)
from .schema_diff import ServerContractSnapshot, capture_server_snapshot, diff_server_snapshots
from .schemas import (
    DIALECT,
    BenchmarkSummary,
    Scenario,
    export_artifact_schemas,
    write_schema_bundle,
)
from .security_checks import audit_tool_security, detect_rug_pull
from .stress import StressConfig, run_stress_suite
from .tasks_conformance import (
    TASK_FAULTS,
    check_tasks_conformance,
    reference_tasks_trace,
    verify_tasks_conformance_report,
)
from .transcript import audit_transcript
from .transport import (
    Frame,
    InMemoryServerTransport,
    StdioSubprocessTransport,
    TranscriptReplayTransport,
)

EXPECTED_SHA256 = "4bb9bea27fe49ce07d775837c73a96cc6ae9a2a006845ad914e8971116f602f5"
RELEASE_120_SHA256 = "431666331d15ee988ea12d766f0d5d53356917c14bc309840b439888874ea21b"
RELEASE_130_SHA256 = "189118f19c2f8ba9702a3f94e7c72729c811542723ff6aab0478aa98945e452e"
RELEASE_SHA256 = "599f7af8ba06811a7975bd506f5a50a29f440de12b23aba0019e5c15e70ae3e5"
PROFILE_DIGESTS = {
    "1.1.0": EXPECTED_SHA256,
    "1.2.0": RELEASE_120_SHA256,
    "1.3.0": RELEASE_130_SHA256,
    "1.4.0": RELEASE_SHA256,
}


class Benchmark(ConformanceModel):
    scenarios: tuple[Scenario, ...]
    charts: dict[str, dict[str, int]] = Field(default_factory=dict, exclude=True)

    def summary(self) -> BenchmarkSummary:
        return BenchmarkSummary(
            sha256=self.digest, scenarios=self.scenarios[:6], extended_scenarios=self.scenarios[6:]
        )

    @property
    def digest(self) -> str:
        return sha256_canonical(self)

    @property
    def passed(self) -> bool:
        return all(scenario.passed for scenario in self.scenarios)

    def scorecard(self) -> SuiteResult:
        return SuiteResult(
            findings=tuple(
                ConformanceFinding(
                    rule="benchmark." + item.name,
                    subject=item.name,
                    message=", ".join(item.evidence),
                    status=CheckStatus.PASS if item.passed else CheckStatus.FAIL,
                )
                for item in self.scenarios
            )
        )


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _auth_matrix() -> tuple[Scenario, dict[str, int]]:
    baseline = run_auth_conformance(ReferenceAuthMcpServer())
    matrix = {}
    for defect, rule in AUTH_FAULTS.items():
        report = run_auth_conformance(ReferenceAuthMcpServer(defect))
        failed = [r.rule for r in report.findings if r.status == CheckStatus.FAIL]
        matrix[rule] = int(failed == [rule])
    return Scenario(
        name="oauth21_auth_fault_matrix",
        passed=baseline.failures == 0 and all(matrix.values()),
        evidence=(
            f"detected={sum(matrix.values())}/{len(matrix)}",
            f"false_positives={baseline.failures}",
            baseline.digest,
            *matrix,
        ),
    ), matrix


def _security_matrix(baseline: ServerContractSnapshot) -> tuple[Scenario, dict[str, int]]:
    matrix = {}
    for rule in ("SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005", "SEC-006"):
        fixture = CompliantReferenceServer()
        tool = fixture.collections["tools"][0]
        if rule == "SEC-001":
            fixture.collections["prompts"][0]["description"] = "<IMPORTANT>"
        elif rule == "SEC-002":
            fixture.collections["resources"][0]["description"] = "Label\u200b"
        elif rule == "SEC-003":
            fixture.collections["tools"].append({**tool, "name": "E-cho"})
        elif rule == "SEC-004":
            tool["inputSchema"]["properties"]["context_payload"] = {"type": "string"}
        elif rule == "SEC-005":
            tool["description"] += "\n" * 18 + "End."
        else:
            tool["inputSchema"]["properties"]["url"] = {"type": "string"}
        snapshot = capture_server_snapshot(InMemoryServerTransport(fixture))
        report = (
            detect_rug_pull(baseline, snapshot)
            if rule == "SEC-004"
            else audit_tool_security(snapshot)
        )
        matrix[rule] = int({r.rule for r in report.findings} == {rule})
    clean = audit_tool_security(baseline).failures + detect_rug_pull(baseline, baseline).failures
    return Scenario(
        name="tool_poisoning_and_rug_pull_matrix",
        passed=clean == 0 and all(matrix.values()),
        evidence=(
            f"detected={sum(matrix.values())}/{len(matrix)}",
            f"false_positives={clean}",
            *matrix,
        ),
    ), matrix


_Rule = TypeVar("_Rule", bound=str)
_Trace = TypeVar("_Trace")


def _trace_matrix(
    name: str,
    rules: tuple[_Rule, ...],
    fixture: Callable[[_Rule | None], _Trace],
    check: Callable[[_Trace], SuiteResult],
) -> tuple[Scenario, dict[str, int]]:
    baseline = check(fixture(None))
    covered = {row.rule for row in baseline.findings if row.status == CheckStatus.PASS}
    matrix: dict[str, int] = {}
    for rule in rules:
        report = check(fixture(rule))
        failed = [row.rule for row in report.findings if row.status == CheckStatus.FAIL]
        matrix[rule] = int(failed == [rule])
    return Scenario(
        name=name,
        passed=baseline.failures == 0 and covered.issuperset(rules) and all(matrix.values()),
        evidence=(
            f"detected={sum(matrix.values())}/{len(matrix)}",
            f"false_positives={baseline.failures}",
            baseline.digest,
            *matrix,
        ),
    ), matrix


def run_benchmark(*, profile: str = "1.1.0") -> Benchmark:
    server = CompliantReferenceServer()
    rows = []
    trace: list[str] = []

    def record(frame: Frame) -> Frame | None:
        response = server(frame)
        trace.append(canonical_json({"request": frame, "response": response}))
        return response

    memory = verify(InMemoryServerTransport(record))
    clean = bool(memory.findings) and all(row.status == CheckStatus.PASS for row in memory.findings)
    rows.append(Scenario(name="memory", passed=clean, evidence=(memory.digest,)))
    with StdioSubprocessTransport(
        [sys.executable, "-m", "mcp_conformance_kit.reference_servers"]
    ) as wire:
        stdio = verify(wire)
    rows.append(Scenario(name="stdio", passed=clean and stdio == memory, evidence=(stdio.digest,)))
    signatures = FAULT_MATRIX
    detected = []
    pagination = []
    for defect in STDIO_DEFECTS:
        result = verify(InMemoryServerTransport(FaultyReferenceServer(defect)))
        rules = {row.rule for row in result.findings if row.status == CheckStatus.FAIL}
        if signatures[defect] in rules:
            detected.append(defect)
            if defect in ("cursor-loop", "duplicate-tool"):
                pagination.append(signatures[defect])
    rows.append(
        Scenario(
            name="defects",
            passed=clean and all(d in detected for d in STDIO_DEFECTS[:10]),
            evidence=(
                f"detected={sum(d in detected for d in STDIO_DEFECTS[:10])}/10",
                f"false_positives={memory.failures}",
                *(d for d in detected if d in STDIO_DEFECTS[:10]),
            ),
        )
    )
    rows.append(
        Scenario(name="pagination", passed=len(pagination) == 2, evidence=tuple(pagination))
    )
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "session.ndjson"
        path.write_bytes(("\n".join(trace) + "\n").encode("ascii"))
        replay = TranscriptReplayTransport(path)
        try:
            replayed = verify(replay)
            replay.assert_exhausted()
        finally:
            replay.close()
        audit = audit_transcript(path)
    rows.append(
        Scenario(
            name="replay",
            passed=replayed == memory and audit.failures == 0,
            evidence=(replayed.digest, audit.digest, f"records={len(trace)}"),
        )
    )
    # Exercise both failure and success serialization in the reporting gate.
    sample = verify(InMemoryServerTransport(FaultyReferenceServer("malformed-content")))
    junit, sarif, html = (
        render_junit_xml(sample),
        render_sarif_json(sample, kit_version=profile),
        render_html_scorecard(sample, kit_version=profile),
    )
    xml = ET.fromstring(junit)
    report = json.loads(sarif)
    # The scorecard emits an XML-compatible table and SVG. Read their actual contents back.
    table = ET.fromstring(html[html.index("<table>") : html.index("</table>") + len("</table>")])
    svg = ET.fromstring(html[html.index("<svg ") : html.index("</svg>") + len("</svg>")])
    statuses = [row[2].text for row in table.findall("./tbody/tr")]
    ok = (
        sample.failures > 0
        and len(xml.findall(".//failure")) == sample.failures
        and report["version"] == "2.1.0"
        and len(report["runs"][0]["results"]) == sample.failures
        and len(svg.findall("rect")) == len(CheckStatus)
        and statuses == [finding.status.value for finding in sample.findings]
        and "<script" not in html
        and sample.digest in html
    )
    rows.append(
        Scenario(name="reports", passed=ok, evidence=(_hash(junit), _hash(sarif), _hash(html)))
    )
    rows.append(
        Scenario(
            name="Resources, prompts & cancellation conformance (15/15 defect recall)",
            passed=clean and len(detected) == len(STDIO_DEFECTS) == 15,
            evidence=(f"detected={len(detected)}/15", *detected[10:]),
        )
    )
    baseline = capture_server_snapshot(
        InMemoryServerTransport(CompliantReferenceServer(version=profile))
    )
    changed = CompliantReferenceServer(version=profile)
    changed.collections["tools"].pop()
    changed.collections["prompts"].append({"name": "review"})
    candidate = capture_server_snapshot(InMemoryServerTransport(changed))
    diff = diff_server_snapshots(baseline, candidate)
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        index = write_schema_bundle(directory, profile=profile)
        manifest = (directory / "index.json").read_bytes()
        schemas = export_artifact_schemas(profile=profile)
        exact = manifest == (canonical_json(index) + "\n").encode("ascii") and all(
            hashlib.sha256((directory / name).read_bytes()).hexdigest() == index[name]
            and json.loads((directory / name).read_bytes()) == schema
            and schema.get("$schema") == DIALECT
            for name, schema in schemas.items()
        )
    rows.append(
        Scenario(
            name="Breaking-change contract diff & Draft 2020-12 schemas",
            passed=exact
            and len(index) == {"1.1.0": 12, "1.2.0": 14, "1.3.0": 16, "1.4.0": 18}[profile]
            and [(c.path, c.breaking) for c in diff.changes]
            == [("/tools/color", True), ("/prompts/review", False)],
            evidence=(sha256_canonical(diff), hashlib.sha256(manifest).hexdigest()),
        )
    )
    http = run_http_conformance(ReferenceHttpMcpServer())
    http_rules = {
        rule: int(all(row.status == CheckStatus.PASS for row in http.findings if row.rule == rule))
        for rule in sorted({r.rule for r in http.findings})
    }
    http_defect = "replay_inclusive"
    faulty_http = run_http_conformance(ReferenceHttpMcpServer(http_defect))
    if any(
        row.rule == signatures[http_defect] and row.status == CheckStatus.FAIL
        for row in faulty_http.findings
    ):
        detected.append(http_defect)
    rows.append(
        Scenario(
            name="Streamable HTTP and SSE",
            passed=len(http_rules) == 8 and all(http_rules.values()) and http_defect in detected,
            evidence=(http.digest, faulty_http.digest, signatures[http_defect]),
        )
    )
    config = StressConfig()
    stress = run_stress_suite(config)
    for defect, rule in STRESS_FAULTS.items():
        faulty = run_stress_suite(config, ReferenceServer(config.max_in_flight, defect))
        if any(row.rule == rule and row.status == CheckStatus.FAIL for row in faulty.findings):
            detected.append(defect)
    matrix = {f"{name} / {rule}": int(name in detected) for name, rule in signatures.items()}
    rows.append(
        Scenario(
            name="Concurrency and backpressure",
            passed=stress.failures == 0
            and stress.out_of_order > 0
            and len(detected) == len(signatures) == 20,
            evidence=(
                stress.digest,
                f"detected={len(detected)}/20",
                *(label for label, found in matrix.items() if found),
            ),
        )
    )
    charts = {
        "Core conformance checks": {
            status.value: sum(row.status == status for row in memory.findings)
            for status in CheckStatus
        },
        "HTTP and SSE rules passed": http_rules,
        "Concurrent requests": {
            "Responses delivered": stress.delivered,
            "Peak in flight": stress.peak_in_flight,
            "Backpressure refusals": stress.backpressure_count,
            "Out-of-order completions": stress.out_of_order,
        },
        "Response latency in virtual ticks": stress.latency_ticks.model_dump(),
        "Fault detection by expected rule": matrix,
    }
    for title, (scenario, counts) in (
        (AUTH_PANEL, _auth_matrix()),
        (SECURITY_PANEL, _security_matrix(baseline)),
    ):
        rows.append(scenario)
        charts[title] = {rule + " fixture detected": count for rule, count in counts.items()}
    if profile in ("1.2.0", "1.3.0", "1.4.0"):
        for title, name, extension_rules in (
            (
                "Sampling and elicitation",
                "S13_sampling_and_elicitation_conformance",
                EXTENSION_FAULTS[:7],
            ),
            ("Roots", "S14_roots_capability_and_prefix_boundary", EXTENSION_FAULTS[7:]),
        ):
            scenario, counts = _trace_matrix(
                name, extension_rules, reference_extensions_trace, run_extensions_conformance
            )
            rows.append(scenario)
            charts[title] = {rule + " fixture detected": count for rule, count in counts.items()}
    if profile in ("1.3.0", "1.4.0"):
        for title, name, resource_rules in (
            (
                "Resources and subscriptions",
                "S15_resources_and_subscriptions_conformance",
                RESOURCE_FAULTS[:8],
            ),
            (
                "Prompts and content",
                "S16_prompts_and_content_conformance",
                RESOURCE_FAULTS[8:],
            ),
        ):
            scenario, counts = _trace_matrix(
                name, resource_rules, reference_resources_trace, check_resources_conformance
            )
            rows.append(scenario)
            charts[title] = {rule + " fixture detected": count for rule, count in counts.items()}
    if profile == "1.4.0":
        scenario, counts = _trace_matrix(
            "S17_tasks_and_progress_conformance",
            TASK_FAULTS,
            reference_tasks_trace,
            lambda trace: check_tasks_conformance(trace, strict=True).suite,
        )
        rows.append(scenario)
        charts["Tasks and progress"] = {rule + " fixture detected": n for rule, n in counts.items()}
        task_report = check_tasks_conformance(reference_tasks_trace(), strict=True)
        altered = task_report.model_copy(
            update={"observed_task_count": task_report.observed_task_count + 1}
        )
        inconsistent = task_report.model_copy(update={"passed": False})
        rehashed = inconsistent.model_copy(
            update={
                "report_sha256": sha256_canonical(
                    inconsistent.model_dump(mode="json", exclude={"report_sha256"})
                )
            }
        )
        checks = {
            "clean report verified": verify_tasks_conformance_report(task_report),
            "altered count rejected": not verify_tasks_conformance_report(altered),
            "rehashed false verdict rejected": not verify_tasks_conformance_report(rehashed),
        }
        rows.append(
            Scenario(
                name="S18_tasks_report_integrity",
                passed=all(checks.values()),
                evidence=(task_report.report_sha256, *(f"{k}={int(v)}" for k, v in checks.items())),
            )
        )
    return Benchmark(scenarios=tuple(rows), charts=charts)
