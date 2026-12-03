"""Passive, sequence-aware audit of paired exchanges from a captured session."""

from __future__ import annotations

from pathlib import Path

from ._core import Ledger, SuiteResult, canonical_json
from ._rpc import envelope, has_code, valid_request
from ._schema import matches
from .extended_checks import check_contents, check_messages, check_template, valid_prompt_arguments
from .protocol_checks import COLLECTIONS, handshake, identities, page
from .schema_checks import check_call, inspect_tool
from .transport import Frame, transcript_records


def audit_transcript(path: str | Path) -> SuiteResult:
    log = Ledger()
    tools: dict[str, Frame] = {}
    inventory_complete = False
    initialized = False
    ready = False
    seen: dict[str, set[str]] = {}
    cursors: dict[str, set[str]] = {}
    expected: dict[str, str | None] = {}
    listings: dict[str, list[Frame]] = {}
    snapshots: dict[str, str] = {}
    from_start: dict[str, bool] = {}
    count = 0
    for count, (request, reply) in enumerate(transcript_records(Path(path)), 1):
        method = request.get("method")
        subject = f"record {count} {method}" if isinstance(method, str) else f"record {count}"
        if not envelope(log, request, reply, subject):
            continue
        params = request.get("params", {})
        if not valid_request(request):
            log.check(
                "rpc.rejection",
                subject,
                has_code(reply, -32600),
                "Expected invalid-request rejection",
            )
        elif method == "notifications/initialized":
            ready = True
        elif reply is None:
            continue
        elif not isinstance(params, dict):
            log.check(
                "rpc.rejection", subject, has_code(reply, -32602), "Expected invalid parameters"
            )
        elif method == "initialize" and "result" in reply:
            initialized = handshake(log, reply) is not None
            ready = False
        elif method == "ping":
            log.check("rpc.ping", subject, reply.get("result") == {}, "Expected empty ping result")
        elif (
            isinstance(method, str)
            and method.endswith("/list")
            and (method[:-5] in COLLECTIONS or method == "resources/templates/list")
        ):
            key = "resourceTemplates" if method == "resources/templates/list" else method[:-5]
            if "error" in reply:
                if (
                    key == "resourceTemplates"
                    and "cursor" not in params
                    and has_code(reply, -32601)
                ):
                    log.skip("resource.template", subject, "Resource templates not implemented")
                elif isinstance(params.get("cursor"), str) and params["cursor"] == expected.get(
                    key
                ):
                    log.check(
                        "list.result", subject, False, "Advertised continuation cursor was rejected"
                    )
                elif "cursor" in params:
                    log.check(
                        "list.invalid_cursor",
                        subject,
                        has_code(reply, -32602),
                        "Expected invalid-params rejection",
                    )
                else:
                    log.check("list.result", subject, False, "List request rejected")
                continue
            parsed = page(log, reply, key, subject)
            if parsed is None:
                continue
            items, token = parsed
            if (
                "cursor" not in params
                or key not in seen
                or params.get("cursor") != expected.get(key)
            ):
                from_start[key] = "cursor" not in params
                listings[key] = []
                seen[key] = set()
                cursors[key] = set()
                if key == "tools" and from_start[key]:
                    tools.clear()
                    inventory_complete = False
            identities(log, items, key, subject, seen[key])
            if key == "resourceTemplates":
                for item in items:
                    check_template(log, item)
            listings[key].extend(items)
            if token is not None:
                log.check(
                    "list.cycle",
                    subject,
                    token not in cursors[key] and token != params.get("cursor"),
                    "Cursor cycle detected",
                )
                cursors[key].add(token)
            expected[key] = token
            if key == "tools":
                for item in items:
                    if inspect_tool(log, item, subject):
                        tools[item["name"]] = item
            if token is None and from_start[key]:
                snapshot = canonical_json(listings[key])
                if key in snapshots:
                    log.check(
                        "list.determinism",
                        subject,
                        snapshots[key] == snapshot,
                        "Ordered listing changed",
                    )
                snapshots[key] = snapshot
                if key == "tools":
                    inventory_complete = all(
                        item.get("name") in tools
                        for item in listings[key]
                        if isinstance(item.get("name"), str)
                    )
        elif method == "resources/read":
            if "error" in reply:
                uri = params.get("uri")
                known = isinstance(uri, str) and uri in seen.get("resources", set())
                log.check(
                    "resource.read",
                    subject,
                    not known and (has_code(reply, -32002) or has_code(reply, -32602)),
                    "Unexpected resource read rejection",
                )
            else:
                check_contents(log, reply, subject)
        elif method == "prompts/get":
            prompt = next(
                (p for p in listings.get("prompts", []) if p.get("name") == params.get("name")),
                None,
            )
            arguments = params.get("arguments", {})
            declarations = (prompt or {}).get("arguments", [])
            if not isinstance(arguments, dict) or (
                valid_prompt_arguments(declarations)
                and any(a.get("required") and a["name"] not in arguments for a in declarations)
            ):
                log.check(
                    "prompt.required",
                    subject,
                    has_code(reply, -32602),
                    "Expected invalid params for an invalid argument list",
                )
            elif "result" in reply or prompt is not None:
                check_messages(log, reply, subject)
        elif method == "tools/call":
            if not initialized and has_code(reply, -32002):
                log.check("init.order", subject, True, "")
                continue
            if initialized and not ready:
                log.check(
                    "init.order",
                    subject,
                    "error" in reply,
                    "Call accepted before initialized notification",
                )
                continue
            name = params.get("name")
            tool = tools.get(name) if isinstance(name, str) else None
            expect_error = None
            if tool is not None:
                schema = tool["inputSchema"]
                expect_error = not matches(schema, params.get("arguments", {}), schema)
            elif inventory_complete:
                expect_error = True
            check_call(
                log, reply, subject, expect_error, tool.get("outputSchema") if tool else None
            )
    log.check("transcript.records", "transcript", count > 0, "Empty transcript")
    return log.result()
