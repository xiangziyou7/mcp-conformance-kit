import sys

import pytest

from mcp_conformance_kit import InMemoryServerTransport, StdioSubprocessTransport, verify
from mcp_conformance_kit._core import Ledger
from mcp_conformance_kit._rpc import Session
from mcp_conformance_kit.extended_checks import (
    check_contents,
    check_messages,
    check_template,
    verify_notifications,
)
from mcp_conformance_kit.reference_servers import CompliantReferenceServer, FaultyReferenceServer


@pytest.mark.parametrize(
    ("contents", "valid"),
    [
        ([{"uri": "file:///a", "text": ""}], True),
        ([{"uri": "urn:doc:1", "blob": "YQ=="}], True),
        ([{"uri": "urn:a", "text": "a"}, {"uri": "urn:b", "blob": ""}], True),
        ([{"uri": "urn:a", "text": "", "blob": ""}], False),
        ([{"uri": "urn:a", "text": 2}], False),
        ([{"uri": "urn:a", "blob": "?"}], False),
        ([{"uri": "urn:a"}], False),
        ([{"uri": "relative", "text": "ok"}], False),
        ([{"uri": "file:///a b", "text": "ok"}], False),
        ([{"uri": "file:///a", "mimeType": 1, "blob": ""}], False),
        ([{"text": "missing URI"}], False),
        ([None], False),
        ([], False),
        (None, False),
        ({}, False),
    ],
)
def test_resource_read_contents(contents, valid):
    log = Ledger()
    check_contents(log, {"result": {"contents": contents}}, "read")
    assert (log.result().failures == 0) == valid


@pytest.mark.parametrize(
    ("uri", "valid"),
    [
        ("demo:///{name}", True),
        ("demo:///{+path}{?q,page}", True),
        ("demo:///{list*}", True),
        ("urn:data:{name:2}", True),
        ("urn:data:{%61.b}", True),
        ("file:///fixed", True),
        ("demo:///{name", False),
        ("demo:///{name}}", False),
        ("demo:///{bad name}", False),
        ("demo:///{}", False),
        ("demo:///{?q,}", False),
        ("demo:///a%fg", False),
        ("demo:///{x:0}", False),
        ("relative/{var}", False),
        (None, False),
    ],
)
def test_template_sanity(uri, valid):
    log = Ledger()
    check_template(log, {"name": "template", "uriTemplate": uri})
    assert (log.result().failures == 0) == valid


@pytest.mark.parametrize("role", ["assistant", "user", "system", None])
@pytest.mark.parametrize(
    ("content", "valid"),
    [
        ({"type": "text", "text": ""}, True),
        ({"type": "audio", "mimeType": "audio/wav", "data": "eA=="}, True),
        ({"type": "image", "mimeType": "image/png", "data": "?"}, False),
        ({"type": "resource", "resource": {"uri": "urn:a", "text": ""}}, True),
        ({"type": "resource_link", "name": "A", "uri": "urn:a"}, True),
        ({"type": "resource_link", "uri": "urn:a"}, False),
        ({"type": "text"}, False),
        (None, False),
    ],
)
def test_prompt_message_role_and_content(role, content, valid):
    log = Ledger()
    check_messages(log, {"result": {"messages": [{"role": role, "content": content}]}}, "get")
    assert (log.result().failures == 0) == (valid and role in ("user", "assistant"))


@pytest.mark.parametrize(
    ("defect", "rule"),
    [
        ("malformed-resource", "resource.contents"),
        ("unknown-resource", "resource.unknown"),
        ("missing-prompt-argument", "prompt.required"),
        ("invalid-prompt-role", "prompt.messages"),
        ("cancel-response", "cancel.silence"),
    ],
)
def test_defect_signatures(defect, rule):
    result = verify(InMemoryServerTransport(FaultyReferenceServer(defect)))
    assert any(row.rule == rule and row.status == "fail" for row in result.findings)


@pytest.mark.parametrize("code", [-32002, -32602, -32601, True])
def test_unknown_resource_error(code):
    server = CompliantReferenceServer()

    def handler(frame):
        reply = server(frame)
        if frame.get("method") == "resources/read" and "error" in reply:
            reply["error"]["code"] = code
        return reply

    result = verify(InMemoryServerTransport(handler))
    assert (result.failures == 0) == (code in (-32002, -32602))


@pytest.mark.parametrize(
    "args", ["x", None, [None], [{"name": ""}], [{"name": "x"}] * 2, [{"name": "x", "required": 1}]]
)
def test_invalid_prompt_descriptor(args):
    server = CompliantReferenceServer()
    server.collections["prompts"][0]["arguments"] = args
    result = verify(InMemoryServerTransport(server))
    assert any(row.rule == "prompt.descriptor" and row.status == "fail" for row in result.findings)


def test_progress_token_cannot_replace_request_id():
    server = CompliantReferenceServer()

    def handler(frame):
        reply = server(frame)
        if "_meta" in frame.get("params", {}):
            reply["id"] = frame["params"]["_meta"]["progressToken"]
        return reply

    result = verify(InMemoryServerTransport(handler))
    assert sum(row.rule == "rpc.id" and row.status == "fail" for row in result.findings) == 2


@pytest.mark.parametrize("stray", [False, True])
def test_stdio_cancels_unanswered_request_and_preserves_fence(stray):
    # The target waits for cancellation and never sends a response. A serial
    # request followed by cancel would time out before reaching the notification.
    program = """
import json, sys
for line in sys.stdin:
    frame = json.loads(line)
    if frame.get('id') == 'cancel-target':
        continue
    if 'id' not in frame:
        if STRAY:
            print(json.dumps(dict(jsonrpc='2.0', id=None, result={})), flush=True)
        continue
    print(json.dumps(dict(jsonrpc='2.0', id=frame['id'], result={})), flush=True)
"""
    log = Ledger()
    with StdioSubprocessTransport(
        [sys.executable, "-c", program.replace("STRAY", str(stray))]
    ) as t:
        verify_notifications(Session(t, log))
    assert (log.result().failures > 0) == stray
