"""Active lifecycle, framing, pagination and tool verification."""

from __future__ import annotations

from . import extended_checks
from ._core import KIT_VERSION, Ledger, SuiteResult, canonical_json
from ._rpc import VERSION, VERSIONS, Session, has_code
from .schema_checks import verify_tools
from .transport import Frame, McpTransport, TranscriptReplayTransport

COLLECTIONS = {"tools": "name", "resources": "uri", "prompts": "name"}


def handshake(log: Ledger, response: Frame | None) -> Frame | None:
    result = (response or {}).get("result")
    if not log.check(
        "init.result", "initialize", isinstance(result, dict), "Expected initialization result"
    ):
        return None
    assert isinstance(result, dict)
    version = result.get("protocolVersion")
    log.check(
        "init.version",
        "initialize",
        isinstance(version, str) and version in VERSIONS,
        "Unsupported or missing protocolVersion",
    )
    info = result.get("serverInfo")
    log.check(
        "init.info",
        "initialize",
        isinstance(info, dict)
        and all(isinstance(info.get(k), str) and info[k].strip() for k in ("name", "version")),
        "Expected nonempty serverInfo name and version",
    )
    caps = result.get("capabilities")
    ok = isinstance(caps, dict) and all(isinstance(caps[k], dict) for k in COLLECTIONS if k in caps)
    log.check("init.capabilities", "initialize", ok, "Expected a capabilities object")
    return caps if isinstance(caps, dict) else None


def page(
    log: Ledger, response: Frame | None, collection: str, subject: str
) -> tuple[list[Frame], str | None] | None:
    result = (response or {}).get("result")
    if not isinstance(result, dict):
        log.check("list.result", subject, False, "Expected a list result object")
        return None
    items = result.get(collection)
    if not log.check(
        "list.items",
        subject,
        isinstance(items, list) and all(isinstance(item, dict) for item in items),
        "Expected an array of objects",
    ):
        return None
    cursor = result.get("nextCursor")
    if not log.check(
        "list.cursor",
        subject,
        "nextCursor" not in result or isinstance(cursor, str),
        "nextCursor must be a string when present",
    ):
        return None
    assert isinstance(items, list)
    return items, cursor


def identities(
    log: Ledger, items: list[Frame], collection: str, subject: str, seen: set[str]
) -> None:
    for item in items:
        key = item.get(
            "uriTemplate" if collection == "resourceTemplates" else COLLECTIONS[collection]
        )
        if log.check(
            "list.identity", subject, isinstance(key, str) and bool(key), "Missing item identity"
        ):
            assert isinstance(key, str)
            log.check("list.unique", subject, key not in seen, "Duplicate item identity")
            seen.add(key)


def collect(
    session: Session, collection: str, limit: int, run: int
) -> tuple[list[Frame], set[str], bool]:
    method = (
        "resources/templates/list" if collection == "resourceTemplates" else collection + "/list"
    )
    cursor = None
    cursors: set[str] = set()
    seen: set[str] = set()
    entries: list[Frame] = []
    for index in range(limit):
        subject = f"{method} run {run} page {index + 1}"
        reply = session.call(method, subject, {"cursor": cursor} if cursor is not None else {})
        if collection == "resourceTemplates" and index == 0 and has_code(reply, -32601):
            session.log.skip("resource.template", method, "Resource templates not implemented")
            return [], cursors, True
        parsed = page(session.log, reply, collection, subject)
        if parsed is None:
            break
        items, cursor = parsed
        entries.extend(items)
        identities(session.log, items, collection, subject, seen)
        if cursor is None:
            return entries, cursors, True
        if not session.log.check(
            "list.cycle", subject, cursor not in cursors, "Cursor cycle detected"
        ):
            break
        cursors.add(cursor)
    else:
        session.log.check(
            "list.limit", method, False, "Pagination did not terminate within page limit"
        )
    return entries, cursors, False


def initialize(session: Session, version: str = KIT_VERSION) -> Frame | None:
    return session.call(
        "initialize",
        "initialize",
        {
            "protocolVersion": VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-conformance-kit", "version": version},
        },
    )


def initialized(session: Session) -> None:
    session.exchange(
        {"jsonrpc": "2.0", "method": "notifications/initialized"}, "notifications/initialized"
    )


def verify(
    transport: McpTransport, *, strict_lifecycle: bool = True, max_pages: int = 64
) -> SuiteResult:
    """Run one fresh session. The caller owns and closes the transport."""
    if max_pages < 1:
        raise ValueError("max_pages must be positive")
    log = Ledger()
    session = Session(transport, log)
    if strict_lifecycle:
        subject = "tools/call before initialize"
        reply = session.call("tools/call", subject, {"name": "echo", "arguments": {"text": "x"}})
        log.check(
            "init.order",
            subject,
            reply is not None and "error" in reply and not has_code(reply, -32602),
            "Expected lifecycle rejection before initialization",
        )
    version = (
        transport._client_version()
        if isinstance(transport, TranscriptReplayTransport)
        else KIT_VERSION
    )
    legacy = version == "0.1.0"
    caps = handshake(log, initialize(session, version))
    if caps is None:
        return log.result()
    initialized(session)
    reply = session.exchange({"jsonrpc": "2.0", "method": "ping", "id": "ping-1"}, "ping")
    log.check(
        "rpc.ping", "ping", reply is not None and reply.get("result") == {}, "Expected empty result"
    )
    for frame, subject, code in [
        ({"jsonrpc": "1.0", "id": -1, "method": "ping"}, "invalid version", -32600),
        ({"jsonrpc": "2.0", "id": -2}, "missing method", -32600),
        ({"jsonrpc": "2.0", "id": -3, "method": "mck/unknown"}, "unknown method", -32601),
        ({"jsonrpc": "2.0", "id": -4, "method": "ping", "params": []}, "invalid params", -32602),
    ]:
        log.check(
            "rpc.rejection",
            subject,
            has_code(session.exchange(frame, subject), code),
            f"Expected error code {code}",
        )
    for collection in COLLECTIONS:
        if collection not in caps:
            log.skip("list.capability", collection, "Capability not advertised")
            continue
        first, cursors, complete = collect(session, collection, max_pages, 1)
        second, other, repeated = collect(session, collection, max_pages, 2)
        if complete and repeated:
            log.check(
                "list.determinism",
                collection,
                canonical_json(first) == canonical_json(second),
                "Ordered listing changed between traversals",
            )
        invalid = "__mck_invalid_cursor__"
        while invalid in cursors or invalid in other:
            invalid += "_"
        subject = collection + "/list invalid cursor"
        log.check(
            "list.invalid_cursor",
            subject,
            has_code(session.call(collection + "/list", subject, {"cursor": invalid}), -32602),
            "Expected invalid-params rejection",
        )
        if collection == "tools":
            verify_tools(session, first)
        elif not legacy and collection == "resources":
            extended_checks.verify_resources(session, first)
            templates, _, _ = collect(session, "resourceTemplates", max_pages, 1)
            for template in templates:
                extended_checks.check_template(log, template)
        elif not legacy and collection == "prompts":
            extended_checks.verify_prompts(session, first)
    if not legacy:
        extended_checks.verify_notifications(session)
    return log.result()
