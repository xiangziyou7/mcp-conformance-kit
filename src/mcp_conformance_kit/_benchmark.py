"""Six portable release gates. All observations in the digest are semantic."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from ._core import (
    CheckStatus,
    ConformanceFinding,
    ConformanceModel,
    SuiteResult,
    canonical_json,
    sha256_canonical,
)
from .protocol_checks import verify
from .reference_servers import DEFECTS, CompliantReferenceServer, FaultyReferenceServer
from .reporters import render_html_scorecard, render_junit_xml, render_sarif_json
from .transcript import audit_transcript
from .transport import (
    Frame,
    InMemoryServerTransport,
    StdioSubprocessTransport,
    TranscriptReplayTransport,
)

EXPECTED_SHA256 = "cbf96e1dc5a17e114cafff2a39efbfbb26fe18d8830164fe7bef829a821eace3"


class Scenario(ConformanceModel):
    name: str
    passed: bool
    evidence: tuple[str, ...]


class Benchmark(ConformanceModel):
    scenarios: tuple[Scenario, ...]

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
    signatures = {
        "notification-response": "rpc.notification",
        "stringified-id": "rpc.id",
        "result-and-error": "rpc.exclusive",
        "cursor-loop": "list.cycle",
        "duplicate-tool": "list.unique",
        "missing-required": "tool.outcome",
        "malformed-content": "tool.content",
        "unknown-method": "rpc.response",
        "unstable-order": "list.determinism",
        "version-crash": "rpc.exchange",
    }
    detected = []
    pagination = []
    for defect in DEFECTS:
        result = verify(InMemoryServerTransport(FaultyReferenceServer(defect)))
        rules = {row.rule for row in result.findings if row.status == CheckStatus.FAIL}
        if signatures[defect] in rules:
            detected.append(defect)
            if defect in ("cursor-loop", "duplicate-tool"):
                pagination.append(signatures[defect])
    rows.append(
        Scenario(
            name="defects",
            passed=clean and len(detected) == len(DEFECTS),
            evidence=(
                f"detected={len(detected)}/10",
                f"false_positives={memory.failures}",
                *detected,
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
    return Benchmark(scenarios=tuple(rows))
