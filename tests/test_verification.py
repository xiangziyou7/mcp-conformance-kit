import pytest

from mcp_conformance_kit import CheckStatus, InMemoryServerTransport, verify
from mcp_conformance_kit._core import Ledger
from mcp_conformance_kit.protocol_checks import handshake, page
from mcp_conformance_kit.reference_servers import CompliantReferenceServer, FaultyReferenceServer
from mcp_conformance_kit.schema_checks import check_call, inspect_tool


@pytest.mark.parametrize(
    ("defect", "rule", "subject"),
    [
        ("notification-response", "rpc.notification", "notifications/initialized"),
        ("stringified-id", "rpc.id", "initialize"),
        ("result-and-error", "rpc.exclusive", "initialize"),
        ("cursor-loop", "list.cycle", "tools/list run 1 page 2"),
        ("duplicate-tool", "tool.unique", "echo"),
        ("missing-required", "tool.outcome", "echo/missing/text"),
        ("malformed-content", "tool.content", "color/valid"),
        ("unknown-method", "rpc.response", "unknown method"),
        ("unstable-order", "list.determinism", "tools"),
        ("version-crash", "rpc.exchange", "invalid version"),
    ],
)
def test_defect_explained_at_expected_exchange(defect, rule, subject):
    result = verify(InMemoryServerTransport(FaultyReferenceServer(defect)))
    failures = {
        (row.rule, row.subject) for row in result.findings if row.status == CheckStatus.FAIL
    }
    assert (rule, subject) in failures


@pytest.mark.parametrize(
    ("key", "value", "rule"),
    [
        ("protocolVersion", "unknown", "init.version"),
        ("protocolVersion", None, "init.version"),
        ("protocolVersion", [], "init.version"),
        ("capabilities", [], "init.capabilities"),
        ("capabilities", {"tools": True}, "init.capabilities"),
        ("serverInfo", {}, "init.info"),
        ("serverInfo", {"name": "", "version": "1"}, "init.info"),
        ("serverInfo", {"name": "x", "version": 1}, "init.info"),
    ],
)
def test_handshake_fields(key, value, rule):
    result = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "serverInfo": {"name": "server", "version": "1"},
    }
    log = Ledger()
    handshake(log, {"result": {**result, key: value}})
    assert [row.rule for row in log.rows if row.status == CheckStatus.FAIL] == [rule]


@pytest.mark.parametrize("collection", ["resources", "tools", "prompts"])
@pytest.mark.parametrize("bad", [None, 1, "page", {}, [None], ["name"]])
def test_page_requires_list_of_objects(collection, bad):
    log = Ledger()
    assert page(log, {"result": {collection: bad}}, collection, "page") is None
    assert log.result().failures == 1


@pytest.mark.parametrize(
    ("name", "ok"),
    [
        ("a", True),
        ("A.b-1_test", True),
        ("a" * 128, True),
        ("a" * 129, False),
        ("", False),
        ("path/tool", False),
        ("tools call", False),
        ("中文", False),
        (42, False),
        ("x\n", False),
    ],
)
def test_tool_names(name, ok):
    assert (
        inspect_tool(
            Ledger(),
            {"name": name, "description": "Test", "inputSchema": {"type": "object"}},
            "tool",
        )
        == ok
    )


@pytest.mark.parametrize(
    ("result", "expect_error", "failures"),
    [
        ({"content": []}, False, 0),
        ({"content": [], "isError": False}, True, 1),
        ({"content": [], "isError": True}, True, 0),
        ({"content": [], "isError": 1}, True, 1),
        ({"content": [], "structuredContent": []}, False, 1),
        ({"content": [{"type": "text"}]}, False, 1),
        ({"content": {}}, False, 1),
        ({}, False, 1),
        ("bad", False, 1),
        ({"content": [], "isError": True}, False, 1),
    ],
)
def test_tool_result_semantics(result, expect_error, failures):
    log = Ledger()
    check_call(log, {"result": result}, "call", expect_error)
    assert log.result().failures == failures


@pytest.mark.parametrize(
    ("structured", "ok"), [({}, False), ({"n": True}, False), ({"n": 3}, True), (None, False)]
)
def test_structured_result(structured, ok):
    schema = {"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]}
    log = Ledger()
    check_call(
        log, {"result": {"content": [], "structuredContent": structured}}, "output", False, schema
    )
    assert (log.result().failures == 0) == ok


def test_page_limit_fails_without_loop():
    result = verify(InMemoryServerTransport(CompliantReferenceServer()), max_pages=1)
    assert any(
        row.rule == "list.limit" and row.status == CheckStatus.FAIL for row in result.findings
    )


def test_relaxed_lifecycle_does_not_send_preinit_probe():
    calls = []
    server = CompliantReferenceServer()

    def record(frame):
        calls.append(frame.get("method"))
        return server(frame)

    result = verify(InMemoryServerTransport(record), strict_lifecycle=False)
    assert result.failures == 0
    assert calls[0] == "initialize"


def test_absent_capability_and_unsupported_schema_are_visible():
    server = CompliantReferenceServer()
    del server.collections["resources"]
    server.collections["tools"][0]["inputSchema"]["allOf"] = [{}]
    result = verify(InMemoryServerTransport(server))
    assert result.failures == 0
    skipped = {(row.rule, row.subject) for row in result.findings if row.status == CheckStatus.SKIP}
    assert skipped == {("list.capability", "resources"), ("tool.inputSchema", "echo")}
