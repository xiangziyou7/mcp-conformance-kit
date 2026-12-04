"""Deterministic reports without timestamps, host paths, or remote assets."""

from __future__ import annotations

import html
import re
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Mapping

from ._core import KIT_VERSION, CheckSeverity, CheckStatus, SuiteResult, canonical_json
from .auth_conformance import AuthConformanceReport
from .security_checks import SecurityAuditReport

AUTH_PANEL = "OAuth 2.1 Auth Conformance Matrix"
SECURITY_PANEL = "Tool Security / Rug-Pull Audit"

_INVALID_XML = re.compile("[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _clean(value: str) -> str:
    return _INVALID_XML.sub("\ufffd", value)


def render_junit_xml(result: SuiteResult) -> str:
    counts = Counter(row.status for row in result.findings)
    root = ET.Element(
        "testsuite",
        name="MCP conformance",
        tests=str(len(result.findings)),
        failures=str(result.failures),
        skipped=str(counts[CheckStatus.SKIP]),
        errors="0",
    )
    for index, row in enumerate(result.findings, 1):
        case = ET.SubElement(
            root, "testcase", classname=_clean(row.rule), name=_clean(f"{index}. {row.subject}")
        )
        if row.status == CheckStatus.FAIL:
            ET.SubElement(case, "failure", message=_clean(row.message), type=row.severity.value)
        elif row.status == CheckStatus.SKIP:
            ET.SubElement(case, "skipped", message=_clean(row.message))
    return ET.tostring(root, encoding="unicode")


def render_sarif_json(result: SuiteResult, *, kit_version: str = KIT_VERSION) -> str:
    rules = sorted({row.rule for row in result.findings})
    levels = {
        CheckSeverity.REQUIRED: "error",
        CheckSeverity.RECOMMENDED: "warning",
        CheckSeverity.ADVISORY: "note",
    }
    modules = {
        "rpc": "_rpc",
        "tool": "schema_checks",
        "transcript": "transcript",
        "benchmark": "_benchmark",
        "resource": "extended_checks",
        "prompt": "extended_checks",
        "cancel": "extended_checks",
        "progress": "extended_checks",
    }
    findings = []
    for row in result.findings:
        if row.status != CheckStatus.FAIL:
            continue
        if row.rule.startswith("AUTH-"):
            module = "auth_conformance"
        elif row.rule.startswith("SEC-"):
            module = "security_checks"
        elif row.rule.startswith("EXT-"):
            module = "extensions_conformance"
        elif row.rule.startswith("HTTP-"):
            module = "http_conformance"
        elif row.rule.startswith("STRESS-"):
            module = "stress"
        else:
            module = modules.get(row.rule.partition(".")[0], "protocol_checks")
        location = {"artifactLocation": {"uri": f"src/mcp_conformance_kit/{module}.py"}}
        findings.append(
            {
                "ruleId": row.rule,
                "level": levels[row.severity],
                "message": {"text": f"{row.subject}: {row.message}"},
                "locations": [
                    {
                        "physicalLocation": location,
                        "logicalLocations": [{"fullyQualifiedName": row.subject or row.rule}],
                    }
                ],
            }
        )
    return canonical_json(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcp-conformance-kit",
                            "version": kit_version,
                            "rules": [{"id": rule} for rule in rules],
                        }
                    },
                    "results": findings,
                }
            ],
        }
    )


def _chart(title: str, values: Mapping[str, int]) -> str:
    maximum = max(1, max(values.values(), default=0))
    height = 24 * len(values)
    rows = []
    for i, (label, value) in enumerate(values.items()):
        y = i * 24
        width = 180 * value // maximum
        rows.append(
            f'<text x="0" y="{y + 15}">{html.escape(_clean(label))}</text>'
            f'<rect x="400" y="{y + 3}" width="{width}" height="14" fill="#287851"/>'
            f'<text x="594" y="{y + 15}">{value}</text>'
        )
    title = html.escape(_clean(title))
    return (
        f'<section><h2>{title}</h2><svg viewBox="0 0 650 {height}" role="img" '
        f'aria-label="{title}"><title>{title}</title>' + "".join(rows) + "</svg></section>"
    )


def render_html_scorecard(
    result: SuiteResult,
    *,
    benchmark_digest: str | None = None,
    charts: Mapping[str, Mapping[str, int]] | None = None,
    kit_version: str = KIT_VERSION,
) -> str:
    counts = Counter(row.status for row in result.findings)
    label = "Benchmark" if benchmark_digest is not None else "Result"
    digest = html.escape(benchmark_digest) if benchmark_digest is not None else result.digest
    colors = {"pass": "#287851", "fail": "#b13b35", "skip": "#6b7280"}
    total = max(1, len(result.findings))
    segments = []
    x = 0
    for status in CheckStatus:
        width = 600 * counts[status] // total
        segments.append(f'<rect x="{x}" width="{width}" height="18" fill="{colors[status]}"/>')
        x += width

    def escape(value: str) -> str:
        return html.escape(_clean(value))

    rows = "".join(
        f"<tr><td>{escape(row.rule)}</td><td>{escape(row.subject)}</td>"
        f"<td>{row.status.value}</td><td>{escape(row.message)}</td></tr>"
        for row in result.findings
    )
    panels = dict(charts or {})
    if isinstance(result, AuthConformanceReport):
        panels[AUTH_PANEL] = {
            f"{row.rule} {row.status.value}": int(row.status == CheckStatus.PASS)
            for row in result.findings
        }
    if isinstance(result, SecurityAuditReport):
        issues = Counter(row.rule for row in result.findings)
        panels[SECURITY_PANEL] = {
            f"SEC-{i:03} findings": issues[f"SEC-{i:03}"]
            for i in range(1, 7)
            if i != 4 or result.baseline_fingerprint is not None
        }
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>MCP conformance</title>'
        "<style>body{font:16px system-ui;max-width:72rem;margin:2rem auto;padding:1rem}"
        "table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #aaa;"
        "text-align:left;padding:.4rem}code,td{overflow-wrap:anywhere}</style><main>"
        f"<h1>MCP conformance {escape(kit_version)}</h1><p>{counts[CheckStatus.PASS]} passed, "
        f"{result.failures} failed, {counts[CheckStatus.SKIP]} skipped</p>"
        '<svg viewBox="0 0 600 18" width="100%" height="18" role="img" aria-label="Check outcomes">'
        + "".join(segments)
        + f"</svg><p>{label} SHA-256 <code>{digest}</code></p>"
        + "".join(_chart(title, values) for title, values in panels.items())
        + "<table><thead><tr><th>Rule</th><th>Subject</th><th>Status</th><th>Message</th></tr>"
        f"</thead><tbody>{rows}</tbody></table></main></html>"
    )
