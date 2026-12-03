import json
import subprocess
import sys

import pytest

from mcp_conformance_kit import audit_transcript
from mcp_conformance_kit.transport import StdioSubprocessTransport


def record(path, exchanges):
    path.write_bytes(
        b"".join(
            json.dumps({"request": req, "response": res}).encode() + b"\n" for req, res in exchanges
        )
    )
    return audit_transcript(path)


def test_malformed_request_preserves_invalid_request_error(tmp_path):
    reply = {"id": None, "jsonrpc": "2.0", "error": {"code": -32600, "message": "Invalid request"}}
    for req in (
        {"jsonrpc": "2.0", "method": "ping", "id": True},
        {"jsonrpc": "1.0", "method": "ping"},
    ):
        assert record(tmp_path / "capture", [(req, reply)]).failures == 0


def test_capture_detects_advertised_cursor_rejected(tmp_path):
    def request(index, params):
        return {"jsonrpc": "2.0", "id": index, "method": "prompts/list", "params": params}

    rows = [
        (request(1, {}), {"jsonrpc": "2.0", "id": 1, "result": {"prompts": [], "nextCursor": "p"}}),
        (
            request(2, {"cursor": "p"}),
            {"jsonrpc": "2.0", "id": 2, "error": {"code": -32602, "message": "bad cursor"}},
        ),
    ]
    assert record(tmp_path / "capture", rows).failures == 1


@pytest.mark.parametrize(
    ("line", "expected"), [(b"null\n", -32600), (b"[]\n", -32600), (b"{\n", -32700)]
)
def test_stdio_reference_distinguishes_parse_and_request_errors(line, expected):
    out = subprocess.run(
        [sys.executable, "-m", "mcp_conformance_kit.reference_servers"],
        input=line,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert json.loads(out.stdout)["error"]["code"] == expected


def test_unsolicited_server_notification_does_not_consume_reply():
    code = (
        "import sys; sys.stdin.buffer.readline(); "
        'print(\'{"jsonrpc":"2.0","method":"notifications/message"}\'); '
        'print(\'{"jsonrpc":"2.0","id":1,"result":{}}\', flush=True)'
    )
    with StdioSubprocessTransport([sys.executable, "-c", code]) as transport:
        assert transport.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})["result"] == {}
