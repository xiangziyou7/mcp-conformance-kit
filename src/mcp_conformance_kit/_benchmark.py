"""Ten portable release gates. All observations in the digest are semantic."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from pydantic import Field

from ._core import (
    CheckStatus,
    ConformanceFinding,
    ConformanceModel,
    SuiteResult,
    canonical_json,
    sha256_canonical,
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
from .reporters import render_html_scorecard, render_junit_xml, render_sarif_json
from .schema_diff import capture_server_snapshot, diff_server_snapshots
from .schemas import (
    DIALECT,
    BenchmarkSummary,
    Scenario,
    export_artifact_schemas,
    write_schema_bundle,
)
from .stress import StressConfig, run_stress_suite
from .transcript import audit_transcript
from .transport import (
    Frame,
    InMemoryServerTransport,
    StdioSubprocessTransport,
    TranscriptReplayTransport,
)

EXPECTED_SHA256 = "e906f76147c2cd17ae57c5b70b2dcd8c010803f02786b94076e76848378a66d2"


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


def run_benchmark() -> Benchmark:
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
        render_sarif_json(sample),
        render_html_scorecard(sample),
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
    baseline = capture_server_snapshot(InMemoryServerTransport(CompliantReferenceServer()))
    changed = CompliantReferenceServer()
    changed.collections["tools"].pop()
    changed.collections["prompts"].append({"name": "review"})
    candidate = capture_server_snapshot(InMemoryServerTransport(changed))
    diff = diff_server_snapshots(baseline, candidate)
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        index = write_schema_bundle(directory)
        manifest = (directory / "index.json").read_bytes()
        schemas = export_artifact_schemas()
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
            and len(index) == 10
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
    return Benchmark(scenarios=tuple(rows), charts=charts)
