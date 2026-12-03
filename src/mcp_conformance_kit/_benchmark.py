"""Eight portable release gates. All observations in the digest are semantic."""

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
from .schema_diff import capture_server_snapshot, diff_server_snapshots
from .schemas import DIALECT, export_artifact_schemas, write_schema_bundle
from .transcript import audit_transcript
from .transport import (
    Frame,
    InMemoryServerTransport,
    StdioSubprocessTransport,
    TranscriptReplayTransport,
)

EXPECTED_SHA256 = "e15b9cc672c832a86605ec40b8df12524821c7bfc09d833e48b73d14d9df184d"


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
        "malformed-resource": "resource.contents",
        "unknown-resource": "resource.unknown",
        "missing-prompt-argument": "prompt.required",
        "invalid-prompt-role": "prompt.messages",
        "cancel-response": "cancel.silence",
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
            passed=clean and all(d in detected for d in DEFECTS[:10]),
            evidence=(
                f"detected={sum(d in detected for d in DEFECTS[:10])}/10",
                f"false_positives={memory.failures}",
                *(d for d in detected if d in DEFECTS[:10]),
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
            passed=clean and len(detected) == len(DEFECTS) == 15,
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
            and len(index) == 4
            and [(c.path, c.breaking) for c in diff.changes]
            == [("/tools/color", True), ("/prompts/review", False)],
            evidence=(sha256_canonical(diff), hashlib.sha256(manifest).hexdigest()),
        )
    )
    return Benchmark(scenarios=tuple(rows))
