import json

import pytest
from pydantic import ValidationError

from mcp_conformance_kit import (
    CheckStatus,
    ConformanceFinding,
    InMemoryServerTransport,
    SuiteResult,
    canonical_json,
    sha256_canonical,
)
from mcp_conformance_kit._core import Ledger, decode_object
from mcp_conformance_kit._rpc import envelope


@pytest.mark.parametrize(
    ("value", "encoded"),
    [
        (None, "null"),
        (True, "true"),
        (False, "false"),
        (3, "3"),
        (-7, "-7"),
        (0.5, "0.5"),
        ("中文", '"\\u4e2d\\u6587"'),
        (["\n"], '["\\n"]'),
        ({"z": [], "a": {}}, '{"a":{},"z":[]}'),
        ({"n": {"b": 1, "a": 2}}, '{"n":{"a":2,"b":1}}'),
    ],
)
def test_canonical_encoding(value, encoded):
    assert canonical_json(value) == encoded
    assert json.loads(encoded) == value


@pytest.mark.parametrize(
    "value",
    [
        float("nan"),
        float("inf"),
        -float("inf"),
        (1,),
        {2: "key"},
        [{"x": {None: 1}}],
        b"bytes",
        object(),
        {"nested": [float("nan")]},
    ],
)
def test_reject_non_json(value):
    with pytest.raises(ValueError):
        canonical_json(value)


@pytest.mark.parametrize(
    "wire",
    [
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":1e999}',
        b'{"b": {"x":1,"x":2}}',
        b"[]",
        b"null",
        b"false",
        b"1",
        b'"\xff"',
        b"{}{}",
    ],
)
def test_strict_decoder(wire):
    with pytest.raises(ValueError):
        decode_object(wire)


def test_result_is_immutable_and_roundtrips():
    row = ConformanceFinding(
        rule="rpc.id", subject="ping", status=CheckStatus.PASS, message="Passed"
    )
    with pytest.raises(ValidationError):
        row.rule = "other"
    with pytest.raises(ValidationError):
        ConformanceFinding(**row.model_dump(), bogus=True)
    result = SuiteResult(findings=(row,))
    assert SuiteResult.model_validate_json(canonical_json(result)) == result
    assert sha256_canonical(result.model_dump(mode="json")) == result.digest


@pytest.mark.parametrize("sent", [1, 0, -1, "1", "", "客户端"])
@pytest.mark.parametrize("received", [1, 0, -1, "1", "", "客户端", None, True, 1.0])
def test_id_value_and_wire_type(sent, received):
    log = Ledger()
    ok = envelope(
        log,
        {"method": "ping", "id": sent},
        {"jsonrpc": "2.0", "result": {}, "id": received},
        "ping",
    )
    assert ok == (type(sent) is type(received) and sent == received)
    assert log.result().failures == int(not ok)


@pytest.mark.parametrize("version", [None, 2, "1.0", "2", [], {}, "2.0"])
def test_response_version(version):
    assert envelope(Ledger(), {"id": 1}, {"jsonrpc": version, "id": 1, "result": {}}, "wire") == (
        version == "2.0"
    )


@pytest.mark.parametrize("code", [-32602, 0, -1, True, "1", 1.0, None, {}, []])
@pytest.mark.parametrize("message", ["bad request", 1, None])
def test_error_object(code, message):
    reply = {"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": message}}
    assert envelope(Ledger(), {"id": 1}, reply, "wire") == (
        type(code) is int and isinstance(message, str)
    )


@pytest.mark.parametrize(
    ("fields", "ok"),
    [
        ({}, False),
        ({"result": None}, True),
        ({"result": [], "error": {}}, False),
        ({"error": "failure"}, False),
        ({"error": None}, False),
    ],
)
def test_response_alternatives(fields, ok):
    assert envelope(Ledger(), {"id": 1}, {"id": 1, "jsonrpc": "2.0", **fields}, "wire") == ok


def test_memory_isolates_handler_mutations_and_close():
    shared = {"result": []}

    def handler(request):
        request.clear()
        return shared

    transport = InMemoryServerTransport(handler)
    original = {"id": 1}
    response = transport.send(original)
    response["result"].append(1)
    assert original == {"id": 1}
    assert shared == {"result": []}
    transport.close()
    with pytest.raises(ValueError, match="closed"):
        transport.send(original)
