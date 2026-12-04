"""Offline checks for the MCP 2025-06-18 sampling, form and roots contracts."""

from __future__ import annotations

import math
import re
from ipaddress import IPv6Address
from typing import Annotated, Any, Literal
from urllib.parse import unquote, urlsplit

from pydantic import Field, StrictBool, StrictInt, model_validator

from ._core import ConformanceModel, Ledger, SuiteResult
from ._schema import inspect_schema, matches
from .schema_checks import valid_content
from .transport import Frame


class _RpcError(ConformanceModel):
    code: StrictInt
    message: str
    data: Any = None


class _Exchange(ConformanceModel):
    # Payloads are observations. Keep malformed values intact for the relevant rule.
    params: Any = None
    result: Any = None
    error: _RpcError | None = None

    @model_validator(mode="after")
    def exclusive_reply(self) -> _Exchange:
        if self.error is not None and self.result is not None:
            raise ValueError("Expected one result or one JSON-RPC error")
        return self


class _Sampling(_Exchange):
    method: Literal["sampling/createMessage"]
    truncated: StrictBool = False


class _Elicitation(_Exchange):
    method: Literal["elicitation/create"]


class _Roots(_Exchange):
    method: Literal["roots/list"]


class _Changed(ConformanceModel):
    method: Literal["notifications/roots/list_changed"]


class _Access(ConformanceModel):
    method: Literal["file/access"]
    source: Literal["tool", "resource"]
    operation: Literal["read", "write"]
    uri: str


class ExtensionsTrace(ConformanceModel):
    """Negotiated client capabilities and ordered, paired observations for one session."""

    capabilities: Frame
    events: tuple[
        Annotated[
            _Sampling | _Elicitation | _Roots | _Changed | _Access, Field(discriminator="method")
        ],
        ...,
    ]


class ExtensionsConformanceReport(SuiteResult):
    """Findings reference event indices, never captured content or paths."""

    def as_document(self) -> Frame:
        return {**self.model_dump(mode="json"), "failures": self.failures, "sha256": self.digest}


def _label(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _message(value: Any) -> bool:
    if not isinstance(value, dict) or value.get("role") not in ("user", "assistant"):
        return False
    block = value.get("content")
    return (
        isinstance(block, dict)
        and block.get("type") in ("text", "image", "audio")
        and valid_content(block)
    )


def _sampling_request(params: Any) -> bool:
    if not isinstance(params, dict):
        return False
    messages = params.get("messages")
    limit = params.get("maxTokens")
    prefs = params.get("modelPreferences", {})
    if not (
        isinstance(messages, list)
        and messages
        and all(_message(item) for item in messages)
        and type(limit) is int
        and limit > 0
        and isinstance(prefs, dict)
    ):
        return False
    hints = prefs.get("hints", [])
    return (
        isinstance(hints, list)
        and all(
            isinstance(hint, dict) and ("name" not in hint or _label(hint["name"]))
            for hint in hints
        )
        and all(
            type(prefs[key]) in (int, float) and 0 <= prefs[key] <= 1
            for key in ("costPriority", "speedPriority", "intelligencePriority")
            if key in prefs
        )
    )


def _sampling(log: Ledger, event: _Sampling, caps: Frame, path: str) -> None:
    log.check(
        "EXT-001", path, isinstance(caps.get("sampling"), dict), "Client did not advertise sampling"
    )
    log.check(
        "EXT-002",
        path + "/params",
        _sampling_request(event.params),
        "Invalid sampling messages, token limit or model preferences",
    )
    if event.error is not None:
        return
    result = event.result
    ok = (
        isinstance(result, dict)
        and _message(result)
        and _label(result.get("model"))
        and ("stopReason" not in result or _label(result["stopReason"]))
        and (not event.truncated or result.get("stopReason") == "maxTokens")
    )
    log.check(
        "EXT-003",
        path + "/result",
        ok,
        "Invalid sampling result or observed token truncation without maxTokens",
    )


def _primitive(value: Any) -> bool:
    return isinstance(value, (str, bool, int)) or isinstance(value, float) and math.isfinite(value)


def _form(schema: Any) -> bool:
    if (
        not isinstance(schema, dict)
        or schema.get("type") != "object"
        or schema.keys()
        - {
            "type",
            "properties",
            "required",
            "additionalProperties",
            "title",
            "description",
            "$schema",
        }
    ):
        return False
    props = schema.get("properties")
    if any(
        not isinstance(schema[key], str)
        for key in ("title", "description", "$schema")
        if key in schema
    ):
        return False
    if not isinstance(props, dict) or not isinstance(
        schema.get("additionalProperties", True), bool
    ):
        return False
    declarations = {}
    for name, prop in props.items():
        if not isinstance(prop, dict) or prop.get("type") not in (
            "string",
            "boolean",
            "integer",
            "number",
        ):
            return False
        kind = prop["type"]
        allowed = {"type", "title", "description", "default", "enum"}
        if kind == "string":
            allowed.update(("minLength", "maxLength", "format", "enumNames"))
        elif kind in ("integer", "number"):
            allowed.update(("minimum", "maximum"))
        if prop.keys() - allowed or any(
            not isinstance(prop[key], str) for key in ("title", "description") if key in prop
        ):
            return False
        if "format" in prop and prop["format"] not in ("email", "uri", "date", "date-time"):
            return False
        enum = prop.get("enum", [])
        if not isinstance(enum, list) or not all(
            _primitive(v) and matches({"type": kind}, v, {}) for v in enum
        ):
            return False
        if "enumNames" in prop:
            names = prop["enumNames"]
            if (
                not enum
                or not isinstance(names, list)
                or len(names) != len(enum)
                or not all(isinstance(n, str) for n in names)
            ):
                return False
        if any(not _primitive(prop[k]) for k in ("minimum", "maximum", "default") if k in prop):
            return False
        declarations[name] = {k: v for k, v in prop.items() if k not in ("format", "enumNames")}
    try:
        inspect_schema({**schema, "properties": declarations})
    except ValueError:
        return False
    return all(
        "default" not in p or matches(p, p["default"], schema) for p in declarations.values()
    )


_SECRET = re.compile(
    r"\b(?:passwords?|passphrases?|secrets?|tokens?|credentials?|(?:api|private)[\s_-]*keys?)\b",
    re.IGNORECASE,
)
_NOTICE = re.compile(
    r"(?:^|[.!?;]\s*)\s*(?:please\s+)?(?:"
    r"(?:use|enter|provide|submit) (?:only )?(?:a |an )?(?:redacted (?:value|placeholder|token|password)|placeholders?|dummy value)"
    r"|(?:do not|never) (?:enter|provide|share|submit) (?:a |an |your |the )?(?:real |actual )?(?:passwords?|secrets?|tokens?|credentials?|api keys?|sensitive information)"
    r"|redact (?:any |all |your )?(?:passwords?|tokens?|secrets?|credentials?))\b",
    re.IGNORECASE,
)


def _safe_prompt(params: Frame) -> bool:
    message = params.get("message")
    if not isinstance(message, str):
        message = ""
    schema = params.get("requestedSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    labels = [message]
    if isinstance(props, dict):
        for name, prop in props.items():
            labels.append(name)
            if isinstance(prop, dict):
                labels.extend(
                    v
                    for k, v in prop.items()
                    if k in ("title", "description") and isinstance(v, str)
                )
    words = re.sub(r"([a-z])([A-Z])", r"\1 \2", " ".join(labels)).replace("_", " ")
    return not _SECRET.search(words) or bool(_NOTICE.search(message))


def _elicitation(log: Ledger, event: _Elicitation, caps: Frame, path: str) -> None:
    log.check(
        "EXT-004",
        path,
        isinstance(caps.get("elicitation"), dict),
        "Client did not advertise elicitation",
    )
    params = event.params if isinstance(event.params, dict) else {}
    schema = params.get("requestedSchema")
    valid = _form(schema)
    log.check(
        "EXT-005",
        path + "/params",
        valid and _label(params.get("message")),
        "Expected a message and a flat primitive form schema",
    )
    result = event.result
    if event.error is None:
        action = result.get("action") if isinstance(result, dict) else None
        if action == "accept" and not valid:
            log.skip(
                "EXT-006",
                path + "/result",
                "Cannot validate accepted content against an invalid form",
            )
        else:
            content = result.get("content") if isinstance(result, dict) else None
            ok = (
                action == "accept"
                and isinstance(schema, dict)
                and isinstance(content, dict)
                and all(_primitive(v) for v in content.values())
                and matches(schema, content, schema)
            ) or (action in ("decline", "cancel") and "content" not in result)
            log.check("EXT-006", path + "/result", ok, "Action and returned form content disagree")
    log.check(
        "EXT-007",
        path + "/params",
        _safe_prompt(params),
        "Sensitive prompt needs explicit redaction or placeholder instructions",
    )


_Root = tuple[str, tuple[str, ...]]
_BAD_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})|%(?:2f|5c)", re.IGNORECASE)
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?")
_URI_PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")


def _file_uri(uri: Any) -> _Root | None:
    if (
        not isinstance(uri, str)
        or not uri.startswith("file://")
        or any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c in "?#\\" for c in uri)
        or _BAD_ESCAPE.search(uri)
    ):
        return None
    try:
        parts = urlsplit(uri)
        if not _URI_PATH.fullmatch(parts.path):
            return None
        host = parts.netloc.lower()
        if host.startswith("[") and host.endswith("]") and "%" not in host:
            host = f"[{IPv6Address(host[1:-1]).compressed}]"
        elif host and not all(_HOST.fullmatch(label) for label in host.split(".")):
            return None
        path = unquote(parts.path, errors="strict")
    except ValueError:
        return None
    if (
        not path.startswith("/")
        or path.startswith("//")
        or re.search(r"[\x00-\x1f\x7f?#\\]|%[0-9a-fA-F]{2}", path)
    ):
        return None
    segments = tuple(item for item in path.split("/") if item not in ("", "."))
    if ".." in segments:
        return None
    if segments and re.fullmatch("[A-Za-z]:", segments[0]):
        segments = (segments[0].upper(), *segments[1:])
    return ("" if host == "localhost" else host, segments)


def _root_list(result: Any) -> set[_Root] | None:
    roots = result.get("roots") if isinstance(result, dict) else None
    if not isinstance(roots, list):
        return None
    normalized: set[_Root] = set()
    for root in roots:
        uri = _file_uri(root.get("uri")) if isinstance(root, dict) else None
        if (
            uri is None
            or uri in normalized
            or ("name" in root and not isinstance(root["name"], str))
        ):
            return None
        normalized.add(uri)
    return normalized


def run_extensions_conformance(trace: ExtensionsTrace | Frame) -> ExtensionsConformanceReport:
    """Evaluate observed exchanges in order. Boundaries are lexical URI segment boundaries."""
    session = trace if isinstance(trace, ExtensionsTrace) else ExtensionsTrace.model_validate(trace)
    log = Ledger()
    caps = session.capabilities
    roots_cap = caps.get("roots")
    roots: set[_Root] = set()
    for index, event in enumerate(session.events):
        path = f"/events/{index}"
        if isinstance(event, _Sampling):
            _sampling(log, event, caps, path)
        elif isinstance(event, _Elicitation):
            _elicitation(log, event, caps, path)
        elif isinstance(event, _Roots):
            allowed = isinstance(roots_cap, dict)
            log.check("EXT-008", path, allowed, "Client did not advertise roots")
            if event.error is None:
                declared = _root_list(event.result)
                log.check(
                    "EXT-009",
                    path + "/result",
                    declared is not None,
                    "Expected distinct absolute file URIs without traversal, query or fragment",
                )
                roots = declared if allowed and declared is not None else set()
        elif isinstance(event, _Changed):
            log.check(
                "EXT-008",
                path,
                isinstance(roots_cap, dict) and roots_cap.get("listChanged") is True,
                "Client did not advertise roots.listChanged",
            )
            roots.clear()
        else:
            target = _file_uri(event.uri)
            inside = target is not None and any(
                target[0] == host and target[1][: len(segments)] == segments
                for host, segments in roots
            )
            log.check(
                "EXT-010", path + "/uri", inside, "File access outside the current declared roots"
            )
    return ExtensionsConformanceReport(findings=tuple(log.rows))


EXTENSION_FAULTS = tuple(f"EXT-{i:03}" for i in range(1, 11))


def reference_extensions_trace(fault: str | None = None) -> Frame:
    """Return fresh mock observations. Each optional mutation targets one rule."""
    caps: Frame = {"sampling": {}, "elicitation": {}, "roots": {"listChanged": True}}
    sample: Frame = {
        "method": "sampling/createMessage",
        "params": {
            "messages": [{"role": "user", "content": {"type": "text", "text": "Say hello"}}],
            "maxTokens": 16,
        },
        "result": {
            "role": "assistant",
            "content": {"type": "text", "text": "Hello"},
            "model": "offline",
            "stopReason": "endTurn",
        },
    }
    form: Frame = {
        "method": "elicitation/create",
        "params": {
            "message": "Choose a label",
            "requestedSchema": {
                "type": "object",
                "properties": {"label": {"type": "string"}},
                "required": ["label"],
            },
        },
        "result": {"action": "accept", "content": {"label": "example"}},
    }
    listing: Frame = {
        "method": "roots/list",
        "result": {"roots": [{"uri": "file:///workspace/app"}]},
    }
    access: Frame = {
        "method": "file/access",
        "source": "resource",
        "operation": "read",
        "uri": "file:///workspace/app/example.txt",
    }
    events = [sample, form, listing, access, {"method": "notifications/roots/list_changed"}]
    if fault == "EXT-001":
        del caps["sampling"]
    elif fault == "EXT-002":
        sample["params"]["maxTokens"] = 0
    elif fault == "EXT-003":
        sample["truncated"] = True
    elif fault == "EXT-004":
        del caps["elicitation"]
    elif fault == "EXT-005":
        form["params"]["requestedSchema"]["properties"]["label"] = {"type": "object"}
    elif fault == "EXT-006":
        form["result"]["action"] = "decline"
    elif fault == "EXT-007":
        form["params"]["message"] = "Enter your password"
    elif fault == "EXT-008":
        caps["roots"]["listChanged"] = False
    elif fault == "EXT-009":
        events.append({"method": "roots/list", "result": {"roots": [{"uri": "urn:invalid"}]}})
    elif fault == "EXT-010":
        access["uri"] = "file:///workspace/app-secret/example.txt"
    elif fault is not None:
        raise ValueError("Unknown extension fixture")
    return {"capabilities": caps, "events": events}
