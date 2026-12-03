import json
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

import pytest

from mcp_conformance_kit import CheckStatus, ConformanceFinding, SuiteResult
from mcp_conformance_kit._benchmark import EXPECTED_SHA256
from mcp_conformance_kit.cli import main
from mcp_conformance_kit.reporters import render_html_scorecard, render_junit_xml, render_sarif_json


class _Document(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.values = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        assert not any(name in ("src", "href") for name, _ in attrs)

    def handle_data(self, data):
        self.values.append(data)


@pytest.mark.parametrize("status", list(CheckStatus))
def test_reports_roundtrip_untrusted_text(status):
    subject = 'a <server-name> & "引号"'
    row = ConformanceFinding(
        rule="tool.content", subject=subject, message="expected text", status=status
    )
    result = SuiteResult(findings=(row,))
    junit = ET.fromstring(render_junit_xml(result))
    assert junit.find("testcase").get("name").endswith(subject)
    assert int(junit.get("failures")) == (status == CheckStatus.FAIL)
    assert int(junit.get("skipped")) == (status == CheckStatus.SKIP)
    sarif = json.loads(render_sarif_json(result))
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["rules"] == [{"id": "tool.content"}]
    if status == CheckStatus.FAIL:
        assert (
            run["results"][0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
            == subject
        )
    else:
        assert run["results"] == []
    page = _Document()
    page.feed(render_html_scorecard(result))
    page.close()
    assert "svg" in page.tags and "script" not in page.tags and "server-name" not in page.tags
    assert subject in page.values and result.digest in page.values


def test_xml_handles_json_escaped_control_characters():
    row = ConformanceFinding(
        rule="tool.name", subject="input\x01", message="\ud800", status=CheckStatus.FAIL
    )
    result = SuiteResult(findings=(row,))
    xml = ET.fromstring(render_junit_xml(result))
    assert xml.find(".//failure").get("message") == "\ufffd"
    assert render_html_scorecard(result).encode("utf-8")


def test_cli_benchmark_and_scorecard(tmp_path, capsys):
    assert main(["benchmark", "--check", "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["sha256"] == EXPECTED_SHA256
    assert len(output["scenarios"]) == 6
    path = tmp_path / "report.html"
    assert main(["report", "--from-benchmark", "--out", str(path)]) == 0
    doc = _Document()
    page = path.read_text(encoding="utf-8")
    doc.feed(page)
    assert page.isascii() and "http://" not in page and "https://" not in page
    assert doc.tags.count("svg") == 8 and "script" not in doc.tags
    assert {
        "HTTP and SSE rules passed",
        "Response latency in virtual ticks",
        "Fault detection by expected rule",
        "OAuth 2.1 Auth Conformance Matrix",
        "Tool Security / Rug-Pull Audit",
        "swapped_response_id / STRESS-002",
    } <= set(doc.values)
    assert "defects" in doc.values
    assert EXPECTED_SHA256 in doc.values


@pytest.mark.parametrize(("defect", "exit_code"), [(None, 0), ("unknown-method", 1)])
def test_cli_stdio_reports_and_exit(tmp_path, capsys, defect, exit_code):
    cmd = [sys.executable, "-m", "mcp_conformance_kit.reference_servers"]
    if defect:
        cmd.extend(["--defect", defect])
    junit, sarif, html = [tmp_path / ("evidence." + ext) for ext in ("xml", "sarif", "html")]
    assert (
        main(
            [
                "verify-stdio",
                "--cmd",
                *cmd,
                "--json",
                "--junit",
                str(junit),
                "--sarif",
                str(sarif),
                "--html",
                str(html),
            ]
        )
        == exit_code
    )
    output = json.loads(capsys.readouterr().out)
    assert int(ET.parse(junit).getroot().get("failures")) == output["failures"]
    assert len(json.loads(sarif.read_bytes())["runs"][0]["results"]) == output["failures"]
    assert output["sha256"] in html.read_text(encoding="utf-8")


def test_cli_transcript_exit_codes(tmp_path, capsys):
    path = tmp_path / "capture.ndjson"
    assert main(["verify-transcript", "--input", str(path)]) == 2
    path.write_text(
        '{"request":{"method":"notifications/initialized","jsonrpc":"2.0"},"response":null}',
        encoding="utf-8",
    )
    assert main(["verify-transcript", "--input", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["failures"] == 0
    path.write_bytes(b"")
    assert main(["verify-transcript", "--input", str(path)]) == 1
