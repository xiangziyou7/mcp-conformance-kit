"""Advertised tool contracts, content blocks, and deterministic call probes."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from ._core import Ledger
from ._rpc import Session, has_code
from ._schema import Unsupported, inspect_schema, invalid_arguments, matches, witness
from .transport import Frame

NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")


def _data(value: Any) -> bool:
    if not isinstance(value, str) or not value.isascii():
        return False
    try:
        base64.b64decode(value, validate=True)
        return True
    except (ValueError, binascii.Error):
        return False


def _text(field: Any) -> bool:
    return isinstance(field, str) and bool(field.strip())


def valid_content(block: Any) -> bool:
    if not isinstance(block, dict):
        return False
    kind = block.get("type")
    if kind == "text":
        return isinstance(block.get("text"), str)
    if kind in ("image", "audio"):
        return _text(block.get("mimeType")) and _data(block.get("data"))
    if kind == "resource":
        resource = block.get("resource")
        return (
            isinstance(resource, dict)
            and _text(resource.get("uri"))
            and ("text" in resource) != ("blob" in resource)
            and (isinstance(resource.get("text"), str) or _data(resource.get("blob")))
            and ("mimeType" not in resource or _text(resource["mimeType"]))
        )
    return False


def inspect_tool(log: Ledger, tool: Frame, subject: str) -> bool:
    name = tool.get("name")
    ok = log.check(
        "tool.name",
        subject,
        isinstance(name, str) and NAME.fullmatch(name) is not None,
        "Expected 1 to 128 ASCII letters, digits, dots, underscores or hyphens",
    )
    ok &= log.check(
        "tool.description",
        subject,
        _text(tool.get("description")),
        "Expected a nonempty description",
    )
    for key in ("inputSchema", "outputSchema"):
        if key == "outputSchema" and key not in tool:
            continue
        try:
            inspect_schema(tool.get(key))
        except Unsupported as exc:
            log.skip("tool." + key, subject, str(exc))
            ok = False
        except (ValueError, RecursionError) as exc:
            log.check("tool." + key, subject, False, str(exc))
            ok = False
        else:
            log.check("tool." + key, subject, True, "")
    return ok


def check_call(
    log: Ledger,
    reply: Frame | None,
    subject: str,
    expect_error: bool | None,
    output: Frame | None = None,
) -> None:
    if reply is None:
        return
    if "error" in reply:
        log.check(
            "tool.outcome",
            subject,
            expect_error is not False and has_code(reply, -32602),
            "Expected a call result or an invalid-params rejection for an invalid call",
        )
        return
    result = reply.get("result")
    if not log.check(
        "tool.result", subject, isinstance(result, dict), "Expected a call result object"
    ):
        return
    assert isinstance(result, dict)
    rejected = result.get("isError", False)
    log.check(
        "tool.outcome",
        subject,
        type(rejected) is bool and (expect_error is None or rejected is expect_error),
        "Unexpected call outcome",
    )
    content = result.get("content")
    log.check(
        "tool.content",
        subject,
        isinstance(content, list) and all(map(valid_content, content)),
        "Expected an array of well-formed content blocks",
    )
    structured = result.get("structuredContent")
    if output is not None and rejected is False:
        log.check(
            "tool.output",
            subject,
            isinstance(structured, dict) and matches(output, structured, output),
            "structuredContent violates outputSchema",
        )
    elif "structuredContent" in result:
        log.check(
            "tool.output",
            subject,
            isinstance(structured, dict),
            "Expected a structuredContent object",
        )


def verify_tools(session: Session, tools: list[Frame]) -> None:
    names: set[str] = set()
    for i, tool in enumerate(tools):
        name = tool.get("name")
        subject = name if isinstance(name, str) else f"tool[{i}]"
        usable = inspect_tool(session.log, tool, subject)
        if isinstance(name, str):
            session.log.check("tool.unique", subject, name not in names, "Duplicate tool name")
            names.add(name)
        if not usable:
            continue
        schema = tool["inputSchema"]
        try:
            valid = witness(schema, schema)
        except Unsupported as exc:
            session.log.skip("tool.probe", subject, str(exc))
            continue
        cases: list[tuple[str, Any]] = [
            ("valid", valid),
            ("arguments-array", []),
            *invalid_arguments(schema, valid),
        ]
        for label, args in cases:
            case = f"{subject}/{label}"
            reply = session.call("tools/call", case, {"name": name, "arguments": args})
            check_call(session.log, reply, case, label != "valid", tool.get("outputSchema"))
    unknown = "__mck_unknown__"
    while unknown in names:
        unknown += "_"
    case = "tools/call unknown name"
    check_call(
        session.log,
        session.call("tools/call", case, {"name": unknown, "arguments": {}}),
        case,
        True,
    )
