import json
import xml.etree.ElementTree as ET
from dataclasses import FrozenInstanceError

import pytest

from mcp_conformance_kit import (
    ConformanceReport,
    HttpRequest,
    HttpResponse,
    ReferenceHttpMcpServer,
    SseEvent,
    run_http_conformance,
)
from mcp_conformance_kit._rpc import VERSION
from mcp_conformance_kit.cli import main
from mcp_conformance_kit.http_conformance import HTTP_FAULTS, parse_sse

BASE = {"Content-Type": "application/json", "Accept": "application/json"}
INIT = {
    "jsonrpc": "2.0",
    "id": "init",
    "method": "initialize",
    "params": {
        "protocolVersion": VERSION,
        "clientInfo": {"name": "test", "version": "1"},
        "capabilities": {},
    },
}
PING = b'{"jsonrpc":"2.0","id":"ping","method":"ping"}'


def session(app, version=VERSION):
    frame = {**INIT, "params": {**INIT["params"], "protocolVersion": version}}
    response = app.handle(HttpRequest("POST", BASE, json.dumps(frame).encode()))
    assert response.status == 200
    negotiated = json.loads(response.body)["result"]["protocolVersion"]
    headers = {
        **BASE,
        "MCP-Session-Id": response.headers["mcp-session-id"],
        "MCP-Protocol-Version": negotiated,
    }
    notification = b'{"jsonrpc":"2.0","method":"notifications/initialized"}'
    assert app.handle(HttpRequest("POST", headers, notification)).status == 202
    return headers


@pytest.mark.parametrize("defect,rule", HTTP_FAULTS.items())
def test_exact_http_failure_and_exporters(defect, rule, tmp_path, capsys):
    report = run_http_conformance(ReferenceHttpMcpServer(defect))
    assert isinstance(report, ConformanceReport)
    assert {r.rule for r in report.findings if r.status == "fail"} == {rule}
    xml, sarif, html = (tmp_path / name for name in ("junit.xml", "mck.sarif", "report.html"))
    assert (
        main(
            [
                "check-http",
                "--defect",
                defect,
                "--json",
                "--junit",
                str(xml),
                "--sarif",
                str(sarif),
                "--html",
                str(html),
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["sha256"] == report.digest
    failures = json.loads(sarif.read_bytes())["runs"][0]["results"]
    assert all(
        row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith(
            "/http_conformance.py"
        )
        and row["ruleId"] == rule
        for row in failures
    )
    assert len(ET.parse(xml).findall(".//failure")) == len(failures) == report.failures
    assert report.digest in html.read_text(encoding="utf-8")


def test_clean_server_can_be_reused_and_accepts_configured_origin():
    app = ReferenceHttpMcpServer(allowed_origins=["https://profile.invalid"])
    first = run_http_conformance(app, allowed_origin="https://profile.invalid")
    assert run_http_conformance(app, allowed_origin="https://profile.invalid") == first
    assert {r.rule for r in first.findings} == set(HTTP_FAULTS.values())
    assert all(r.status == "pass" for r in first.findings)
    assert not app._sessions


EVENT = SseEvent("a", "message", "first \u96ea\nsecond \u00b5")


@pytest.mark.parametrize(
    ("newline", "cut"),
    [(newline, cut) for newline in ("\r\n", "\n") for cut in range(len(EVENT.encode(newline)) + 1)],
)
def test_sse_every_two_chunk_boundary(newline, cut):
    wire = EVENT.encode(newline)
    assert parse_sse([wire[:cut], b"", wire[cut:]]) == (EVENT,)


@pytest.mark.parametrize(
    "wire",
    [
        b"id: 1\n\n",
        b"data: a\n\n",
        b"id: 1\nevent: message\ndata: a\n",
        b"id: 1\nevent: message\ndata: \xc0\x80\n\n",
        b"id: a\x00b\nevent: m\ndata: a\n\n",
        b"id: a\nid: b\nevent: m\ndata: a\n\n",
        b"id: a\nevent: \ndata: a\n\n",
    ],
)
def test_incomplete_or_invalid_frames(wire):
    with pytest.raises(ValueError):
        parse_sse(wire[i : i + 1] for i in range(len(wire)))


def test_comments_empty_data_and_mixed_line_endings():
    wire = b": heartbeat\r\n\r\nid:a\nevent:b\r\ndata:\r\ndata: c\n\n"
    assert parse_sse(wire[i : i + 1] for i in range(len(wire))) == (SseEvent("a", "b", "\nc"),)


def test_event_data_normalizes_raw_carriage_returns():
    event = SseEvent("a", "message", "one\rtwo\r\nthree")
    assert parse_sse([event.encode()])[0].data == "one\ntwo\nthree"


def test_sse_encoding_handles_escaped_json_surrogate():
    app = ReferenceHttpMcpServer()
    headers = {**session(app), "Accept": "text/event-stream"}
    request = {"jsonrpc": "2.0", "method": "ping", "id": "\ud800"}
    response = app.handle(HttpRequest("POST", headers, json.dumps(request).encode()))
    (event,) = parse_sse(response.chunks)
    assert json.loads(event.data)["id"] == request["id"]


@pytest.mark.parametrize("version", ["2025-03-26", VERSION, "2025-11-25"])
@pytest.mark.parametrize("method", ["POST", "GET", "DELETE"])
def test_negotiated_session_headers(version, method):
    app = ReferenceHttpMcpServer()
    h = {**session(app, version), "Accept": "text/event-stream"}
    for invalid in (None, "2025-99-99", "", "2024-11-05", version + " "):
        bad = h.copy()
        if invalid is None:
            del bad["MCP-Protocol-Version"]
        else:
            bad["MCP-Protocol-Version"] = invalid
        assert app.handle(HttpRequest(method, bad, PING)).status == 400
    assert app.handle(HttpRequest(method, h, PING)).status in (200, 204)


@pytest.mark.parametrize(
    "accept,expected",
    [
        ("application/json", "application/json"),
        ("Text/Event-Stream", "text/event-stream"),
        ("application/json;q=0.4, text/event-stream;q=0.9", "text/event-stream"),
        ("application/json;q=0,*/*", "text/event-stream"),
        ("application/*", "application/json"),
        ("*/*;q=0", None),
        ("text/event-stream;q=nan", None),
        ("image/png", None),
    ],
)
def test_accept_specificity_and_quality(accept, expected):
    app = ReferenceHttpMcpServer()
    response = app.handle(HttpRequest("POST", {**session(app), "Accept": accept}, PING))
    if expected:
        assert response.status == 200 and response.headers["content-type"] == expected
    else:
        assert response.status == 406


@pytest.mark.parametrize("method", ["POST", "GET", "DELETE"])
@pytest.mark.parametrize("origin", ["null", "", "http://localhost.invalid", "http://localhost:81"])
def test_origin_before_dispatch(method, origin):
    app = ReferenceHttpMcpServer()
    h = session(app)
    assert app.handle(HttpRequest(method, {**h, "Origin": origin}, PING)).status == 403
    assert app.handle(HttpRequest("POST", h, PING)).status == 200


def test_cursor_cannot_cross_session_or_stream():
    app = ReferenceHttpMcpServer()
    h, other = ({**session(app), "Accept": "text/event-stream"} for _ in range(2))
    first = parse_sse(app.handle(HttpRequest("GET", h)).chunks)
    second = parse_sse(app.handle(HttpRequest("GET", h)).chunks)
    assert not {e.id for e in first}.intersection(e.id for e in second)
    for index, event in enumerate(first):
        resume = {"Last-Event-ID": event.id}
        assert (
            parse_sse(app.handle(HttpRequest("GET", {**h, **resume})).chunks) == first[index + 1 :]
        )
        assert app.handle(HttpRequest("GET", {**other, **resume})).status == 400
    assert app.handle(HttpRequest("DELETE", h)).status == 204
    assert app.handle(HttpRequest("GET", h)).status == 404
    assert app.handle(HttpRequest("GET", other)).status == 200


def test_payload_byte_limit_and_parse_errors_do_not_consume_session():
    app = ReferenceHttpMcpServer(max_body_bytes=512)
    h = session(app)
    assert app.handle(HttpRequest("POST", h, PING.ljust(512))).status == 200
    assert app.handle(HttpRequest("POST", h, PING.ljust(513))).status == 413
    for raw in (b"", b"[]", b"\xff", b'{"a":0,"a":1}', b"NaN"):
        response = app.handle(HttpRequest("POST", h, raw))
        assert (response.status, response.body) == (400, b"")
    assert app.handle(HttpRequest("POST", h, PING)).status == 200


@pytest.mark.parametrize(
    "factory", [lambda h: HttpRequest("POST", h), lambda h: HttpResponse(200, h)]
)
def test_header_snapshot_is_immutable_and_case_insensitive(factory):
    headers = {"Accept": "application/json"}
    obj = factory(headers)
    headers.clear()
    assert obj.headers == {"accept": "application/json"}
    with pytest.raises(FrozenInstanceError):
        obj.body = b"other"
    with pytest.raises(TypeError):
        obj.headers["accept"] = ""
    with pytest.raises(ValueError):
        factory({"ACCEPT": "a", "Accept": "b"})


def test_app_exceptions_are_findings():
    class Broken:
        def handle(self, request):
            raise ValueError("internal fixture detail")

    result = run_http_conformance(Broken())
    assert {r.rule for r in result.findings if r.status == "fail"} == set(HTTP_FAULTS.values())
    assert "internal fixture detail" not in result.model_dump_json()
