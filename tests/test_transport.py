import json
import sys
import threading
import time

import pytest

from mcp_conformance_kit import (
    StdioSubprocessTransport,
    TranscriptReplayTransport,
    audit_transcript,
)
from mcp_conformance_kit.transport import TransportError, transcript_records

PING = {"id": 1, "method": "ping", "jsonrpc": "2.0"}
PONG = {"id": 1, "result": {}, "jsonrpc": "2.0"}


def test_stdio_framing_and_cleanup():
    code = "import sys; line=sys.stdin.buffer.readline(); sys.stdout.buffer.write(line); sys.stdout.buffer.flush()"
    with StdioSubprocessTransport([sys.executable, "-c", code]) as transport:
        assert transport.send({**PING, "text": "中文"})["text"] == "中文"
    assert transport._process.poll() is not None
    assert not transport._reader.is_alive()
    transport.close()
    with pytest.raises(TransportError, match="closed"):
        transport.send(PING)


@pytest.mark.parametrize("output", [b"{}\xff\n", b"[]\n", b'{"x":NaN}\n', b"x" * 80 + b"\n", b"{}"])
def test_bad_response_closes_process(output):
    code = f"import sys; sys.stdin.buffer.readline(); sys.stdout.buffer.write({output!r}); sys.stdout.buffer.flush()"
    with (
        StdioSubprocessTransport([sys.executable, "-c", code], max_frame_bytes=64) as transport,
        pytest.raises(TransportError),
    ):
        transport.send(PING)
    assert transport._process.poll() is not None
    assert not transport._reader.is_alive()


def test_request_cap_counts_trailing_lf():
    with (
        StdioSubprocessTransport([sys.executable, "-c", "pass"], max_frame_bytes=2) as transport,
        pytest.raises(TransportError, match="byte limit"),
    ):
        transport.send({})


def test_deadline_covers_blocked_write():
    baseline = set(threading.enumerate())
    with StdioSubprocessTransport(
        [sys.executable, "-c", "import time; time.sleep(15)"], timeout=0.4
    ) as transport:
        start = time.monotonic()
        with pytest.raises(TransportError):
            transport.send({"id": 1, "s": "a" * 900000})
        assert time.monotonic() - start < 8
    assert transport._process.poll() is not None
    assert set(threading.enumerate()) <= baseline


def test_closing_server_with_descendant_holding_stdout():
    code = (
        "import subprocess,sys,time; "
        "subprocess.Popen([sys.executable,'-c','import time; time.sleep(15)'],stdout=sys.stdout); "
        "print('{}',flush=True); time.sleep(15)"
    )
    with StdioSubprocessTransport([sys.executable, "-c", code]) as transport:
        assert transport.send(PING) == {}
        start = time.monotonic()
    assert time.monotonic() - start < 6
    assert not transport._reader.is_alive()


@pytest.mark.parametrize(
    "options",
    [
        {"timeout": 0},
        {"timeout": float("nan")},
        {"timeout": float("inf")},
        {"max_frame_bytes": 0},
        {"notification_wait": 0},
        {"notification_wait": 6},
    ],
)
def test_reject_invalid_limits(options):
    with pytest.raises(ValueError):
        StdioSubprocessTransport([sys.executable], **options)


@pytest.mark.parametrize(
    "line",
    [
        b"[]",
        b"{}",
        b'{"request":1,"response":null}',
        b'{"request":{},"response":1}',
        b'{"request":{},"response":null,"time":1}',
        b'{"request":{},"request":{},"response":null}',
        b'{"request":{},"response":{"x":1e999}}',
        b"not json",
        b"\xff",
    ],
)
def test_invalid_transcript_record(tmp_path, line):
    path = tmp_path / "bad.ndjson"
    path.write_bytes(line + b"\n")
    with pytest.raises(ValueError):
        list(transcript_records(path))


def test_replay_requires_identical_request_and_end_of_input(tmp_path):
    path = tmp_path / "trace.ndjson"
    path.write_text(json.dumps({"request": PING, "response": PONG}), encoding="utf-8")
    replay = TranscriptReplayTransport(path)
    with pytest.raises(TransportError, match="match"):
        replay.send({**PING, "id": True})
    replay = TranscriptReplayTransport(path)
    try:
        assert replay.send(dict(reversed(list(PING.items())))) == PONG
        replay.assert_exhausted()
    finally:
        replay.close()
    with pytest.raises(TransportError):
        replay.send(PING)
    replay = TranscriptReplayTransport(path)
    try:
        with pytest.raises(TransportError, match="Unconsumed"):
            replay.assert_exhausted()
    finally:
        replay.close()


def test_transcript_byte_cap(tmp_path):
    path = tmp_path / "trace"
    path.write_bytes(b" " * 12)
    with pytest.raises(TransportError, match="byte limit"):
        list(transcript_records(path, 10))


def test_partial_capture_audits_observed_frame(tmp_path):
    path = tmp_path / "trace.ndjson"
    path.write_text(
        json.dumps({"request": PING, "response": {**PONG, "id": "1"}}), encoding="utf-8"
    )
    result = audit_transcript(path)
    assert [r.rule for r in result.findings if r.status == "fail"] == ["rpc.id"]
    path.write_bytes(b"")
    assert audit_transcript(path).failures == 1
