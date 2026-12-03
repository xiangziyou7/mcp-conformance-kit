"""Active resource, prompt, progress and cancellation checks for a negotiated session."""

from __future__ import annotations

import re
from typing import Any

from ._core import Ledger
from ._rpc import Session, envelope, has_code
from .schema_checks import valid_content
from .transport import Frame, StdioSubprocessTransport

_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_VARIABLE = r"(?:[A-Za-z0-9_]|%[0-9A-Fa-f]{2})+"
_VARSPEC = rf"{_VARIABLE}(?:\.{_VARIABLE})*(?:\*|:[1-9][0-9]{{0,3}})?"
_EXPRESSION = re.compile(rf"\{{[+#./;?&]?{_VARSPEC}(?:,{_VARSPEC})*\}}")


def _name(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _uri(value: Any) -> bool:
    return (
        isinstance(value, str)
        and _SCHEME.match(value) is not None
        and re.search(r'[\s\x00-\x1f\x7f<>"{}|\\^\x60]|%(?![0-9a-fA-F]{2})', value) is None
    )


def check_template(log: Ledger, template: Frame) -> None:
    value = template.get("uriTemplate")
    log.check(
        "resource.template",
        str(value),
        _name(template.get("name"))
        and isinstance(value, str)
        and _uri(_EXPRESSION.sub("x", value)),
        "Expected a named absolute URI template with valid expressions",
    )


def _payload(reply: Frame | None, key: str) -> Any:
    result = (reply or {}).get("result")
    return result.get(key) if isinstance(result, dict) else None


def check_contents(log: Ledger, reply: Frame | None, subject: str) -> None:
    contents = _payload(reply, "contents")
    log.check(
        "resource.contents",
        subject,
        isinstance(contents, list)
        and bool(contents)
        and all(
            isinstance(item, dict)
            and _uri(item.get("uri"))
            and valid_content({"type": "resource", "resource": item})
            for item in contents
        ),
        "Expected resources with a URI and exactly one text or base64 blob payload",
    )


def verify_resources(session: Session, resources: list[Frame]) -> None:
    known = set()
    for resource in resources:
        uri = resource.get("uri")
        if not session.log.check(
            "resource.descriptor",
            str(uri),
            _uri(uri) and _name(resource.get("name")),
            "Expected an absolute resource URI and nonempty name",
        ):
            continue
        assert isinstance(uri, str)
        known.add(uri)
        check_contents(session.log, session.call("resources/read", uri, {"uri": uri}), uri)
    unknown = "mck-unknown:///missing"
    while unknown in known:
        unknown += "_"
    reply = session.call("resources/read", unknown, {"uri": unknown})
    session.log.check(
        "resource.unknown",
        unknown,
        has_code(reply, -32002) or has_code(reply, -32602),
        "Expected resource-not-found or invalid-params error",
    )


def _prompt_content(block: Any) -> bool:
    if isinstance(block, dict) and block.get("type") == "resource_link":
        return _name(block.get("name")) and _uri(block.get("uri"))
    return valid_content(block)


def check_messages(log: Ledger, reply: Frame | None, subject: str) -> None:
    messages = _payload(reply, "messages")
    log.check(
        "prompt.messages",
        subject,
        isinstance(messages, list)
        and all(
            isinstance(message, dict)
            and message.get("role") in ("user", "assistant")
            and _prompt_content(message.get("content"))
            for message in messages
        ),
        "Expected prompt messages with a user or assistant role and a typed content block",
    )


def valid_prompt_arguments(args: Any) -> bool:
    return (
        isinstance(args, list)
        and all(
            isinstance(arg, dict)
            and _name(arg.get("name"))
            and type(arg.get("required", False)) is bool
            for arg in args
        )
        and len({arg["name"] for arg in args}) == len(args)
    )


def verify_prompts(session: Session, prompts: list[Frame]) -> None:
    for prompt in prompts:
        name = prompt.get("name")
        args = prompt.get("arguments", [])
        if not session.log.check(
            "prompt.descriptor",
            str(name),
            _name(name) and valid_prompt_arguments(args),
            "Expected a named prompt and unique named arguments with boolean required flags",
        ):
            continue
        assert isinstance(name, str)
        values = {arg["name"]: "example" for arg in args}
        reply = session.call("prompts/get", name, {"name": name, "arguments": values})
        check_messages(session.log, reply, name)
        for arg in args:
            if arg.get("required"):
                key = arg["name"]
                subject = f"{name}/missing/{key}"
                missing = {k: v for k, v in values.items() if k != key}
                reply = session.call("prompts/get", subject, {"name": name, "arguments": missing})
                session.log.check(
                    "prompt.required",
                    subject,
                    has_code(reply, -32602),
                    "Expected invalid params for an omitted required argument",
                )


def verify_notifications(session: Session) -> None:
    log = session.log
    for token in (73, "progress-2"):
        subject = f"ping progress {token}"
        reply = session.call("ping", subject, {"_meta": {"progressToken": token}})
        log.check(
            "progress.response",
            subject,
            reply is not None and reply.get("result") == {},
            "Expected a ping response matching the request ID",
        )
    request = {"jsonrpc": "2.0", "id": "cancel-target", "method": "ping"}
    cancel = {
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": request["id"]},
    }
    fence = {"jsonrpc": "2.0", "id": "after-cancel", "method": "ping"}
    target: list[Frame] = []
    fences: list[Frame] = []
    try:
        if isinstance(session.transport, StdioSubprocessTransport):
            replies = session.transport.cancel_pending(request, cancel, fence)
            target = [r for r in replies if r.get("id") == request["id"]]
            fences = [r for r in replies if r.get("id") == fence["id"]]
            quiet = len(replies) == len(target) + len(fences) and len(fences) <= 1
        else:
            reply = session.transport.send(request)
            if reply is not None:
                target.append(reply)
            quiet = session.transport.send(cancel) is None
            reply = session.transport.send(fence)
            if reply is not None:
                fences.append(reply)
    except Exception as exc:  # noqa: BLE001 - arbitrary transport failures become findings.
        log.check(
            "cancel.exchange", "cancel-target", False, f"Exchange raised {type(exc).__name__}"
        )
        return
    log.check(
        "cancel.silence",
        "cancel-target",
        quiet and len(target) <= 1,
        "Unexpected reply during cancellation",
    )
    for reply in target:
        envelope(log, request, reply, "cancel-target")
    pong = fences[0] if fences else None
    if envelope(log, fence, pong, "after-cancel"):
        log.check(
            "cancel.ping",
            "after-cancel",
            pong is not None and pong.get("result") == {},
            "Expected empty ping result after cancellation",
        )
    unknown = {**cancel, "params": {"requestId": "never-issued"}}
    session.exchange(unknown, "cancel unknown request")
    reply = session.call("ping", "after unknown cancellation")
    log.check(
        "cancel.ping",
        "after unknown cancellation",
        reply is not None and reply.get("result") == {},
        "Expected empty ping result after unknown cancellation",
    )
