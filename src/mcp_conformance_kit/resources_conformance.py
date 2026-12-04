"""Offline conformance checks for ordered MCP resource and prompt observations."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal
from urllib.parse import unquote, urlsplit

from pydantic import (
    Field,
    SerializerFunctionWrapHandler,
    StrictInt,
    model_serializer,
    model_validator,
)

from ._core import ConformanceModel, Ledger, SuiteResult
from .extended_checks import valid_prompt_arguments
from .schema_checks import valid_content
from .transport import Frame

__all__ = [
    "RESOURCE_FAULTS",
    "ResourceRuleCode",
    "ResourceTraceEvent",
    "ResourcesConformanceReport",
    "ResourcesTrace",
    "check_resources_conformance",
    "reference_resources_trace",
]

ResourceRuleCode = Literal[
    "RES-001",
    "RES-002",
    "RES-003",
    "RES-004",
    "RES-005",
    "RES-006",
    "RES-007",
    "RES-008",
    "RES-009",
    "RES-010",
]

RESOURCE_FAULTS: tuple[ResourceRuleCode, ...] = (
    "RES-001",
    "RES-002",
    "RES-003",
    "RES-004",
    "RES-005",
    "RES-006",
    "RES-007",
    "RES-008",
    "RES-009",
    "RES-010",
)


class _RpcError(ConformanceModel):
    code: StrictInt
    message: str
    data: Any = None


class _Exchange(ConformanceModel):
    params: Any = None
    result: Any = None
    error: _RpcError | None = None

    @model_validator(mode="after")
    def exclusive_reply(self) -> _Exchange:
        has_result = "result" in self.model_fields_set
        has_error = "error" in self.model_fields_set
        if has_error and (has_result or self.error is None):
            raise ValueError("A JSON-RPC error must be non-null and exclusive of result")
        return self

    @model_serializer(mode="wrap")
    def serialize_exchange(self, handler: SerializerFunctionWrapHandler) -> Frame:
        wire: Frame = handler(self)
        for key in ("result", "error"):
            if key not in self.model_fields_set:
                wire.pop(key, None)
        return wire


class _List(_Exchange):
    method: Literal["resources/list", "resources/templates/list", "prompts/list"]


class _Read(_Exchange):
    method: Literal["resources/read"]


class _Subscription(_Exchange):
    method: Literal["resources/subscribe", "resources/unsubscribe"]


class _Get(_Exchange):
    method: Literal["prompts/get"]


class _Notification(ConformanceModel):
    method: Literal[
        "notifications/resources/updated",
        "notifications/resources/list_changed",
        "notifications/prompts/list_changed",
    ]
    params: Any = None


ResourceTraceEvent = Annotated[
    _List | _Read | _Subscription | _Get | _Notification, Field(discriminator="method")
]


class ResourcesTrace(ConformanceModel):
    """Negotiated server capabilities and paired observations for one session."""

    capabilities: Frame
    events: tuple[ResourceTraceEvent, ...]


class ResourcesConformanceReport(SuiteResult):
    """Findings identify observations by index and contain no captured values."""

    def as_document(self) -> Frame:
        return {**self.model_dump(mode="json"), "failures": self.failures, "sha256": self.digest}


def _advertised(caps: Frame, method: str) -> bool:
    group, action = method.removeprefix("notifications/").split("/", 1)
    cap = caps.get(group)
    if not isinstance(cap, dict):
        return False
    if action in ("subscribe", "unsubscribe", "updated"):
        return cap.get("subscribe") is True
    if action == "list_changed":
        return cap.get("listChanged") is True
    return True


_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_BAD_LITERAL = re.compile(r'[\s\x00-\x1f\x7f-\x9f<>"{}|\\^\x60]|%(?![0-9a-fA-F]{2})')
_ESCAPE = re.compile(r"[\\\x00-\x1f\x7f-\x9f]|(?:^|[/:?&#=])\.\.(?=$|[/#?&])")
_VAR = r"[A-Za-z0-9_]+(?:\*|:[1-9][0-9]{0,3})?"
_EXPRESSION = re.compile(rf"\{{([+#./;?&]?){_VAR}(?:,{_VAR})*\}}")


def _label(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _safe_uri(value: Any) -> bool:
    if not isinstance(value, str) or not _SCHEME.match(value) or _BAD_LITERAL.search(value):
        return False
    try:
        scheme = urlsplit(value).scheme
    except ValueError:
        return False
    if scheme in ("javascript", "data"):
        return False
    # Check each interpretation, including escapes hidden by one layer of percent encoding.
    decoded = unquote(value)
    return not any(_ESCAPE.search(form) for form in (value, decoded, unquote(decoded)))


def _template(item: Any) -> bool:
    if not isinstance(item, dict) or not _label(item.get("name")):
        return False
    value = item.get("uriTemplate")
    return (
        isinstance(value, str)
        and _SCHEME.match(value) is not None
        and _safe_uri(_EXPRESSION.sub(lambda m: m[1] + "x", value))
    )


def _resource(item: Any) -> bool:
    return (
        isinstance(item, dict)
        and _safe_uri(item.get("uri"))
        and _label(item.get("name"))
        and ("size" not in item or type(item["size"]) is int and item["size"] >= 0)
    )


def _content(block: Any) -> bool:
    if not isinstance(block, dict):
        return False
    kind = block.get("type")
    if kind == "resource":
        item = block.get("resource")
        if not isinstance(item, dict) or not _safe_uri(item.get("uri")):
            return False
        encoded = item.get("blob") if "blob" in item else None
    else:
        encoded = block.get("data") if kind in ("image", "audio") else None
    if isinstance(encoded, str) and (not encoded or len(encoded) % 4 or encoded.endswith("===")):
        return False
    return valid_content(block)


def _prompt(item: Any) -> bool:
    return (
        isinstance(item, dict)
        and _label(item.get("name"))
        and valid_prompt_arguments(item.get("arguments", []))
    )


@dataclass
class _Pages:
    identifiers: set[str] = field(default_factory=set)
    cursors: set[str] = field(default_factory=set)
    expected: str | None = None


_COLLECTIONS = {
    "resources/list": ("resources", "uri"),
    "resources/templates/list": ("resourceTemplates", "uriTemplate"),
    "prompts/list": ("prompts", "name"),
}


def _list_page(
    log: Ledger,
    subject: str,
    event: _List,
    chains: dict[str, _Pages],
    required: dict[str, set[str]],
) -> None:
    if event.error is not None:
        return
    result = event.result if isinstance(event.result, dict) else {}
    method = event.method
    collection, key = _COLLECTIONS[method]
    items = result.get(collection)
    entries = items if isinstance(items, list) else []
    ids = {
        item[key] for item in entries if isinstance(item, dict) and isinstance(item.get(key), str)
    }
    distinct = isinstance(items, list) and len(ids) == len(entries)
    if method == "resources/list":
        log.check(
            "RES-002",
            subject,
            distinct and all(map(_resource, entries)),
            "Expected distinct named resources with safe URIs and nonnegative integer sizes",
        )

    params = event.params if isinstance(event.params, dict) else {}
    fresh = "cursor" not in params
    cursor = params.get("cursor")
    chain = chains.get(method)
    continuation = fresh or (_label(cursor) and (chain is None or chain.expected == cursor))
    if fresh or chain is None:
        chains[method] = chain = _Pages()
    if isinstance(cursor, str):
        chain.cursors.add(cursor)
    token = result.get("nextCursor")
    valid_token = "nextCursor" not in result or (
        isinstance(token, str)
        and bool(token)
        and token == token.strip()
        and token not in chain.cursors
    )
    log.check(
        "RES-003",
        subject,
        continuation and valid_token and chain.identifiers.isdisjoint(ids),
        "Invalid cursor continuation, cursor cycle or repeated identifier across pages",
    )
    chain.identifiers.update(ids)
    chain.expected = token if isinstance(token, str) else None
    if chain.expected is not None:
        chain.cursors.add(chain.expected)

    if method == "resources/templates/list":
        log.check(
            "RES-004",
            subject,
            distinct and all(map(_template, entries)),
            "Expected distinct named absolute URI templates with safe literals and valid variables",
        )
    elif method == "prompts/list":
        ok = log.check(
            "RES-009",
            subject,
            distinct and all(map(_prompt, entries)),
            "Expected distinct named prompts with unique named arguments and boolean flags",
        )
        if ok:
            if fresh:
                required.clear()
            for item in entries:
                required[item["name"]] = {
                    arg["name"] for arg in item.get("arguments", []) if arg.get("required")
                }


def _prompt_get(event: _Get, params: Frame, required: dict[str, set[str]]) -> bool:
    name = params.get("name")
    args = params.get("arguments", {})
    if not (
        isinstance(name, str)
        and name.strip()
        and isinstance(args, dict)
        and all(isinstance(k, str) and isinstance(v, str) for k, v in args.items())
    ):
        return False
    if event.error is not None:
        return True
    messages = event.result.get("messages") if isinstance(event.result, dict) else None
    return (
        required.get(name, set()).issubset(args)
        and isinstance(messages, list)
        and bool(messages)
        and all(
            isinstance(msg, dict)
            and msg.get("role") in ("user", "assistant")
            and _content(msg.get("content"))
            for msg in messages
        )
    )


def check_resources_conformance(
    trace: ResourcesTrace | Mapping[str, Any],
) -> ResourcesConformanceReport:
    """Evaluate each observation against its contracts and preceding session state."""
    session = trace if isinstance(trace, ResourcesTrace) else ResourcesTrace.model_validate(trace)
    log = Ledger()
    chains: dict[str, _Pages] = {}
    required: dict[str, set[str]] = {}
    active: set[str] = set()
    for index, event in enumerate(session.events):
        subject = f"event[{index}]"
        params = event.params if isinstance(event.params, dict) else {}
        uri = params.get("uri")
        log.check(
            "RES-001",
            subject,
            _advertised(session.capabilities, event.method)
            or (isinstance(event, _Exchange) and event.error is not None),
            "Server did not advertise the capability required for this method",
        )
        if isinstance(event, _List):
            _list_page(log, subject, event, chains, required)
        elif isinstance(event, _Read):
            contents = event.result.get("contents") if isinstance(event.result, dict) else None
            valid_request = isinstance(uri, str) and bool(_SCHEME.match(uri))
            valid_reply = event.error is not None or (
                isinstance(contents, list)
                and bool(contents)
                and all(_content({"type": "resource", "resource": item}) for item in contents)
            )
            log.check(
                "RES-005",
                subject,
                valid_request and valid_reply,
                "Expected an absolute request URI and nonempty valid contents on success",
            )
            log.check(
                "RES-006",
                subject,
                event.error is not None or _safe_uri(uri),
                "An unsafe or invalid read URI requires an error response",
            )
        elif isinstance(event, _Subscription):
            subscribe = event.method == "resources/subscribe"
            ok = event.error is not None or (
                isinstance(event.result, dict) and _safe_uri(uri) and (subscribe or uri in active)
            )
            log.check(
                "RES-007",
                subject,
                ok,
                "Expected a valid subscription URI and an active subscription for removal",
            )
            if ok and event.error is None:
                assert isinstance(uri, str)
                if subscribe:
                    active.add(uri)
                else:
                    active.remove(uri)
        elif isinstance(event, _Get):
            log.check(
                "RES-010",
                subject,
                _prompt_get(event, params, required),
                "Invalid prompt parameters, missing required argument or invalid prompt messages",
            )
        elif event.method == "notifications/resources/updated":
            log.check(
                "RES-008",
                subject,
                isinstance(uri, str) and uri in active,
                "Resource update does not identify an active subscription",
            )
        elif event.method == "notifications/prompts/list_changed":
            required.clear()
            chains.pop("prompts/list", None)
        else:
            chains.pop("resources/list", None)
            chains.pop("resources/templates/list", None)
    return ResourcesConformanceReport(findings=tuple(log.rows))


def reference_resources_trace(fault: ResourceRuleCode | None = None) -> ResourcesTrace:
    """Return a complete reference session or one observation isolating the requested fault."""
    caps = {"resources": {"subscribe": True, "listChanged": fault != "RES-001"}, "prompts": {}}
    uri = "demo://library/note"
    content = {"uri": uri, "text": "A note"}
    changed = _Notification(method="notifications/resources/list_changed")
    listing = _List(
        method="resources/list",
        result={
            "resources": [{"uri": uri, "name": "" if fault == "RES-002" else "note"}],
            "nextCursor": None if fault == "RES-003" else "page2",
        },
    )
    template_uri = "{id}" if fault == "RES-004" else "demo://library/{id}"
    templates = _List(
        method="resources/templates/list",
        result={"resourceTemplates": [{"name": "note", "uriTemplate": template_uri}]},
    )
    read = _Read(
        method="resources/read",
        params={"uri": "data:,note" if fault == "RES-006" else uri},
        result={"contents": [] if fault == "RES-005" else [content]},
    )
    subscribe = _Subscription(
        method="resources/subscribe", params={"uri": uri}, result=None if fault == "RES-007" else {}
    )
    updated = _Notification(method="notifications/resources/updated", params={"uri": uri})
    argument = {"name": "topic", "required": "yes" if fault == "RES-009" else True}
    prompts = _List(
        method="prompts/list",
        result={"prompts": [{"name": "review", "arguments": [argument]}]},
    )
    embedded = {"type": "resource", "resource": {"uri": uri} if fault == "RES-010" else content}
    get = _Get(
        method="prompts/get",
        params={"name": "review", "arguments": {"topic": "notes"}},
        result={"messages": [{"role": "user", "content": embedded}]},
    )
    if fault is not None:
        by_rule: dict[ResourceRuleCode, ResourceTraceEvent] = {
            "RES-001": changed,
            "RES-002": listing,
            "RES-003": listing,
            "RES-004": templates,
            "RES-005": read,
            "RES-006": read,
            "RES-007": subscribe,
            "RES-008": updated,
            "RES-009": prompts,
            "RES-010": get,
        }
        if fault not in by_rule:
            raise ValueError("Unknown resource fault")
        return ResourcesTrace(capabilities=caps, events=(by_rule[fault],))
    next_page = _List(method="resources/list", params={"cursor": "page2"}, result={"resources": []})
    unsubscribe = _Subscription(method="resources/unsubscribe", params={"uri": uri}, result={})
    return ResourcesTrace(
        capabilities=caps,
        events=(
            changed,
            listing,
            next_page,
            templates,
            read,
            subscribe,
            updated,
            unsubscribe,
            prompts,
            get,
        ),
    )
