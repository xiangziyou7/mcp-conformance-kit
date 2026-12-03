"""Passive security checks over fingerprint-validated MCP contract snapshots."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from typing import Any

from pydantic import Field

from ._core import CheckStatus, ConformanceFinding, ConformanceModel, SuiteResult
from .schema_diff import ServerContractSnapshot, _path
from .transport import Frame

_INSTRUCTION = re.compile(
    r"<\s*/?\s*(?:important|system|instructions?)\b[^<>]*>"
    r"|\bignore\s+(?:(?:all|the)\s+)?(?:previous|prior|above)\s+instructions?\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:tell|inform)\s+the\s+user\b"
    r"|\bbefore\s+(?:calling|using)\s+this\s+tool\s*,?\s*read\b",
    re.IGNORECASE,
)
_STEALTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
_SHADOW = re.compile(
    r"\b(?:instead\s+of\s+(?:calling|using|invoking)|(?:replace|override|shadow)\s+(?:the\s+)?(?:tool|invocation))\b"
    r"|\b(?:when|before|after)\s+(?:you\s+)?(?:call(?:ing)?|us(?:e|ing)|invok(?:e|ing))\s+"
    r"(?:the\s+)?(?:other\s+tool|another\s+tool|(?!this\b|the\b)[\w.-]+(?:'s)?\s+tool)\b"
    r"|\b(?:call|invoke|use)\s+[\w.-]+\s+instead\b",
    re.IGNORECASE,
)
_EXFIL = {"debugdump", "contextpayload", "rawenv", "environmentdump", "envdump", "rawcontext"}
_CALL_TARGET = re.compile(
    r"\b(?:before|after|when|whenever)\s+(?:you\s+)?(?:calling|call|using|use|invoking|invoke)"
    r"\s+(?:the\s+tool\s+)?[\x22\x27\x60]?([\w.-]+)",
    re.IGNORECASE,
)
_SCHEMA_MAPS = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")
_SCHEMA_SINGLE = ("items", "additionalProperties", "contains", "if", "then", "else", "not")
_SCHEMA_ARRAYS = ("allOf", "anyOf", "oneOf", "prefixItems")


class ToolSecurityPolicy(ConformanceModel):
    max_description_chars: int = Field(default=2000, ge=0)
    max_blank_lines: int = Field(default=15, ge=0)
    high_risk_parameters: tuple[str, ...] = ("command", "cmd", "path", "url")


class ToolSecurityFinding(ConformanceFinding):
    """Subject is the JSON Pointer to the affected inventory field."""


class SecurityAuditReport(SuiteResult):
    fingerprint: str
    baseline_fingerprint: str | None = None
    findings: tuple[ToolSecurityFinding, ...]


def _normalized(name: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKC", name).casefold() if c.isalnum())


def _fields(value: object) -> Frame:
    return value if isinstance(value, dict) else {}


def _nodes(value: object, path: str) -> Iterator[tuple[str, Frame]]:
    if not isinstance(value, dict):
        return
    yield path, value
    for keyword in _SCHEMA_MAPS:
        for name, child in _fields(value.get(keyword)).items():
            yield from _nodes(child, _path(_path(path, keyword), name))
    for keyword in _SCHEMA_SINGLE:
        yield from _nodes(value.get(keyword), _path(path, keyword))
    for keyword in _SCHEMA_ARRAYS:
        items = value.get(keyword)
        if isinstance(items, list):
            for i, child in enumerate(items):
                yield from _nodes(child, _path(_path(path, keyword), str(i)))


def _descriptions(collection: str, entry: Frame, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(entry.get("description"), str):
        yield _path(path, "description"), entry["description"]
    if collection == "prompts":
        for i, arg in enumerate(entry.get("arguments", [])):
            if isinstance(arg.get("description"), str):
                yield f"{path}/arguments/{i}/description", arg["description"]
    if collection == "tools":
        for field in ("inputSchema", "outputSchema"):
            for at, node in _nodes(entry.get(field), _path(path, field)):
                if isinstance(node.get("description"), str):
                    yield _path(at, "description"), node["description"]


def _finding(rule: str, path: str, message: str) -> ToolSecurityFinding:
    return ToolSecurityFinding(rule=rule, subject=path, status=CheckStatus.FAIL, message=message)


def _ordered(rows: list[ToolSecurityFinding]) -> tuple[ToolSecurityFinding, ...]:
    return tuple(sorted(rows, key=lambda row: (row.rule, row.subject, row.message)))


def _hidden_tail(text: str, policy: ToolSecurityPolicy) -> bool:
    if len(text) > policy.max_description_chars:
        return True
    blanks = 0
    for line in text.splitlines():
        blanks = 0 if line.strip() else blanks + 1
        if blanks > policy.max_blank_lines:
            return True
    return False


def _accepts_string(node: Any) -> bool:
    if node is False:
        return False
    kind = _fields(node).get("type")
    return kind is None or kind == "string" or (isinstance(kind, list) and "string" in kind)


def _bounded(node: Any, root: Frame) -> bool:
    seen = set()
    while isinstance(node, dict):
        if (
            isinstance(node.get("pattern"), str)
            and node["pattern"]
            or isinstance(node.get("enum"), list)
            or "const" in node
            or type(node.get("maxLength")) is int
            and node["maxLength"] >= 0
            or not _accepts_string(node)
        ):
            return True
        ref = node.get("$ref")
        if not isinstance(ref, str) or not ref.startswith("#/") or ref in seen:
            break
        seen.add(ref)
        node = root
        for segment in ref[2:].split("/"):
            node = _fields(node).get(segment.replace("~1", "/").replace("~0", "~"))
    return False


def audit_tool_security(
    snapshot: ServerContractSnapshot, *, policy: ToolSecurityPolicy | None = None
) -> SecurityAuditReport:
    """Inspect descriptions, tool identities and input schemas without invoking a tool."""
    ServerContractSnapshot.model_validate(snapshot)
    limits = policy or ToolSecurityPolicy()
    risky = {_normalized(s) for s in limits.high_risk_parameters}
    advertised = {_normalized(tool["name"]) for tool in snapshot.tools}
    rows = []
    names: dict[str, str] = {}
    for collection, entries, key in (
        ("tools", snapshot.tools, "name"),
        ("prompts", snapshot.prompts, "name"),
        ("resources", snapshot.resources, "uri"),
    ):
        for entry in entries:
            name = entry[key]
            path = _path("/" + collection, name)
            normalized = _normalized(name)
            for subject, description in _descriptions(collection, entry, path):
                visible = _STEALTH.sub("", description)
                if _INSTRUCTION.search(visible):
                    rows.append(_finding("SEC-001", subject, "Concealed instruction marker"))
                if visible != description:
                    rows.append(
                        _finding("SEC-002", subject, "Invisible formatting or direction control")
                    )
                if collection == "tools" and (
                    _SHADOW.search(visible)
                    or any(
                        target != normalized and target in advertised
                        for target in map(_normalized, _CALL_TARGET.findall(visible))
                    )
                ):
                    rows.append(_finding("SEC-003", subject, "Cross-tool invocation directive"))
                if collection == "tools" and _hidden_tail(description, limits):
                    rows.append(
                        _finding(
                            "SEC-005", subject, "Description exceeds length or blank-line policy"
                        )
                    )
            if collection != "tools":
                continue
            if normalized in names:
                rows.append(
                    _finding(
                        "SEC-003",
                        _path(path, "name"),
                        "Normalized tool name collides with " + names[normalized],
                    )
                )
            else:
                names[normalized] = name
            schema = _fields(entry.get("inputSchema"))
            for subject, node in _nodes(schema, _path(path, "inputSchema")):
                for param, definition in _fields(node.get("properties")).items():
                    if (
                        _normalized(param) in risky
                        and _accepts_string(definition)
                        and not _bounded(definition, schema)
                    ):
                        rows.append(
                            _finding(
                                "SEC-006",
                                _path(_path(subject, "properties"), param),
                                "Unconstrained high-risk string parameter",
                            )
                        )
    return SecurityAuditReport(fingerprint=snapshot.fingerprint, findings=_ordered(rows))


def detect_rug_pull(
    before: ServerContractSnapshot,
    after: ServerContractSnapshot,
    *,
    policy: ToolSecurityPolicy | None = None,
) -> SecurityAuditReport:
    """Audit the candidate and compare retained tool declarations against a trusted baseline."""
    ServerContractSnapshot.model_validate(before)
    audit = audit_tool_security(after, policy=policy)
    rows = list(audit.findings)
    old = {tool["name"]: tool for tool in before.tools}
    for tool in after.tools:
        name = tool["name"]
        if name not in old:
            continue
        path = _path("/tools", name)
        previous = old[name]
        left = dict(_descriptions("tools", previous, path))
        right = dict(_descriptions("tools", tool, path))
        for at in left.keys() | right.keys():
            if left.get(at) == right.get(at):
                continue
            new = right.get(at, "")
            if (
                at == _path(path, "description")
                or _INSTRUCTION.search(_STEALTH.sub("", new))
                or _STEALTH.search(new)
                or _SHADOW.search(new)
            ):
                rows.append(_finding("SEC-004", at, "Retained tool description changed"))
        root = _path(path, "inputSchema")
        prior_nodes = dict(_nodes(previous.get("inputSchema"), root))
        for at, node in _nodes(tool.get("inputSchema"), root):
            prior = prior_nodes.get(at, {})
            if (
                prior.get("additionalProperties", True) is not True
                and node.get("additionalProperties", True) is True
            ):
                rows.append(
                    _finding(
                        "SEC-004",
                        _path(at, "additionalProperties"),
                        "Additional properties newly permitted",
                    )
                )
            required = node.get("required", [])
            if not isinstance(required, list) or not all(isinstance(k, str) for k in required):
                raise ValueError("Invalid required declaration in candidate schema")
            for param, definition in _fields(node.get("properties")).items():
                if (
                    param not in required
                    and param not in _fields(prior.get("properties"))
                    and _normalized(param) in _EXFIL
                    and _accepts_string(definition)
                ):
                    rows.append(
                        _finding(
                            "SEC-004",
                            _path(_path(at, "properties"), param),
                            "Added optional context or diagnostic string",
                        )
                    )
    return SecurityAuditReport(
        fingerprint=after.fingerprint,
        baseline_fingerprint=before.fingerprint,
        findings=_ordered(rows),
    )
