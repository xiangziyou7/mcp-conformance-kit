"""Capture advertised MCP contracts and compare their caller-visible compatibility."""

from __future__ import annotations

from fractions import Fraction
from typing import Any, Self

from pydantic import Field, ValidationInfo, field_validator, model_validator

from ._core import CheckStatus, ConformanceModel, Ledger, sha256_canonical
from ._rpc import Session
from ._schema import ANNOTATIONS, TYPES, _equal
from .extended_checks import valid_prompt_arguments
from .protocol_checks import COLLECTIONS, collect, handshake, initialize, initialized
from .transport import Frame, McpTransport


class ServerContractSnapshot(ConformanceModel):
    serverInfo: Frame
    capabilities: Frame
    tools: tuple[Frame, ...]
    resources: tuple[Frame, ...]
    prompts: tuple[Frame, ...]
    fingerprint: str = Field(pattern="^[0-9a-f]{64}$")

    @field_validator("tools", "resources", "prompts")
    @classmethod
    def _inventory(cls, items: tuple[Frame, ...], info: ValidationInfo) -> tuple[Frame, ...]:
        key = COLLECTIONS[str(info.field_name)]
        names = [item.get(key) for item in items]
        if any(not isinstance(name, str) or not name.strip() for name in names):
            raise ValueError(f"Missing or invalid {key}")
        if len(set(names)) != len(names):
            raise ValueError(f"Duplicate {key}")
        if info.field_name == "prompts" and not all(
            valid_prompt_arguments(item.get("arguments", [])) for item in items
        ):
            raise ValueError("Invalid prompt arguments")
        return tuple(sorted(items, key=lambda item: item[key]))

    @model_validator(mode="after")
    def _integrity(self) -> Self:
        expected = sha256_canonical(self.model_dump(mode="json", exclude={"fingerprint"}))
        if self.fingerprint != expected:
            raise ValueError("Snapshot fingerprint does not match its contents")
        return self


def capture_server_snapshot(transport: McpTransport) -> ServerContractSnapshot:
    """Walk advertised inventories in a fresh session. The caller owns the transport."""
    log = Ledger()
    session = Session(transport, log)
    reply = initialize(session)
    caps = handshake(log, reply)
    entries: Frame = {}
    if caps is not None and not log.result().failures:
        initialized(session)
        for key, identity in COLLECTIONS.items():
            items = collect(session, key, 64, 1)[0] if key in caps else []
            if log.result().failures:
                break
            entries[key] = sorted(items, key=lambda item: item[identity])
    for row in log.rows:
        if row.status == CheckStatus.FAIL:
            raise ValueError(f"{row.subject}: {row.message}")
    assert reply is not None
    body = {"serverInfo": reply["result"]["serverInfo"], "capabilities": caps, **entries}
    return ServerContractSnapshot.model_validate({**body, "fingerprint": sha256_canonical(body)})


class ContractChange(ConformanceModel):
    path: str
    breaking: bool
    description: str


class ContractDiffReport(ConformanceModel):
    baseline_fingerprint: str
    candidate_fingerprint: str
    changes: tuple[ContractChange, ...]

    @property
    def has_breaking(self) -> bool:
        return any(change.breaking for change in self.changes)


_ABSENT = object()
_DOCS = {"description", "title", "icons", "_meta", "annotations"}


def _path(parent: str, key: str) -> str:
    return parent + "/" + key.replace("~", "~0").replace("/", "~1")


def _types(value: Any) -> set[str]:
    if value is _ABSENT:
        return set(TYPES)
    values = value if isinstance(value, list) else [value]
    if not values or not all(isinstance(v, str) and v in TYPES for v in values):
        raise ValueError("Invalid JSON Schema type")
    kinds = set(values)
    if "number" in kinds:
        kinds.add("integer")
    return kinds


def _subset(left: list[Any], right: list[Any]) -> bool:
    return all(any(_equal(a, b) for b in right) for a in left)


class _Comparison:
    def __init__(self) -> None:
        self.changes: list[ContractChange] = []

    def record(self, path: str, breaking: bool, reason: str) -> None:
        self.changes.append(ContractChange(path=path, breaking=breaking, description=reason))

    def schema(self, path: str, old: Any, new: Any, output: bool) -> None:
        if _equal(old, new):
            return
        # Every old input must still be accepted. Every new output must satisfy the old contract.
        source, target = (new, old) if output else (old, new)
        if not isinstance(old, dict) or not isinstance(new, dict):
            safe = source is False or target is True or target == {}
            self.record(path, not safe, "Schema changed")
            return
        for key in sorted(old.keys() | new.keys()):
            a, b = old.get(key, _ABSENT), new.get(key, _ABSENT)
            if _equal(a, b):
                continue
            p = _path(path, key)
            s, t = (b, a) if output else (a, b)
            if key in ("properties", "$defs") and all(
                isinstance(v, dict) or v is _ABSENT for v in (a, b)
            ):
                left, right = old.get(key, {}), new.get(key, {})
                if not left and not right:
                    self.record(p, False, "Changed empty declaration")
                for name in sorted(left.keys() | right.keys()):
                    at = _path(p, name)
                    if name not in left or name not in right:
                        added = name in right
                        if key == "$defs":
                            breaking = not added
                        elif output:
                            # A closed baseline rejects new fields. A removed required
                            # field is reported separately under /required.
                            breaking = added and old.get("additionalProperties", True) is not True
                            if not added:
                                breaking = new.get("additionalProperties", True) is not False
                        else:
                            breaking = not added or name in new.get("required", [])
                        self.record(
                            at, breaking, "Added declaration" if added else "Removed declaration"
                        )
                    else:
                        self.schema(at, left[name], right[name], output)
                continue
            if key in ("items", "additionalProperties"):
                if old.get(key, True) is True and new.get(key, True) is True:
                    self.record(p, False, "Changed explicit default")
                else:
                    self.schema(p, old.get(key, True), new.get(key, True), output)
                continue
            if key in ANNOTATIONS - {"$schema"}:
                safe = True
            elif key == "required":
                if not all(
                    v is _ABSENT or isinstance(v, list) and all(isinstance(name, str) for name in v)
                    for v in (s, t)
                ):
                    raise ValueError("Expected a list of required property names")
                safe = set([] if t is _ABSENT else t) <= set([] if s is _ABSENT else s)
            elif key == "type":
                safe = _types(s) <= _types(t)
            elif key == "enum":
                if not all(v is _ABSENT or isinstance(v, list) for v in (s, t)):
                    raise ValueError("Expected an enum array")
                safe = t is _ABSENT or (isinstance(s, list) and _subset(s, t))
            elif key == "const":
                safe = t is _ABSENT
            elif key in ("minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties"):
                safe = t is _ABSENT or (s is not _ABSENT and t <= s)
            elif key in ("maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties"):
                safe = t is _ABSENT or (s is not _ABSENT and t >= s)
            elif key == "uniqueItems":
                safe = t is not True or s is True
            elif key == "multipleOf":
                safe = t is _ABSENT or (
                    s is not _ABSENT
                    and Fraction(str(t)) > 0
                    and Fraction(str(s)) % Fraction(str(t)) == 0
                )
            else:
                safe = False
            self.record(p, not safe, f"Changed {key}")

    def descriptor(self, path: str, old: Frame, new: Frame, collection: str) -> None:
        for key in sorted(old.keys() | new.keys()):
            a, b = old.get(key, _ABSENT), new.get(key, _ABSENT)
            if _equal(a, b):
                continue
            p = _path(path, key)
            if collection == "tools" and key in ("inputSchema", "outputSchema"):
                if a is _ABSENT or b is _ABSENT:
                    self.record(
                        p, b is _ABSENT or key == "inputSchema", "Changed schema declaration"
                    )
                else:
                    try:
                        self.schema(p, a, b, key == "outputSchema")
                    except (TypeError, ArithmeticError, ValueError) as exc:
                        raise ValueError(f"Invalid schema at {p}") from exc
            elif collection == "prompts" and key == "arguments":
                left = {arg["name"]: arg for arg in old.get(key, [])}
                right = {arg["name"]: arg for arg in new.get(key, [])}
                for name in sorted(left.keys() | right.keys()):
                    at = _path(p, name)
                    if name not in left:
                        self.record(at, right[name].get("required", False), "Added prompt argument")
                    elif name not in right:
                        self.record(at, True, "Removed prompt argument")
                    else:
                        self.descriptor(at, left[name], right[name], "argument")
                if list(left) != list(right) and left.keys() == right.keys():
                    self.record(p, False, "Reordered prompt arguments")
                elif not left and not right:
                    self.record(p, False, "Changed empty argument declaration")
            elif collection == "capabilities" and isinstance(a, dict) and isinstance(b, dict):
                self.descriptor(p, a, b, collection)
            else:
                if collection == "capabilities":
                    breaking = a is not _ABSENT and (b is _ABSENT or a is not False)
                elif collection == "argument" and key == "required":
                    breaking = b is True
                else:
                    breaking = collection != "serverInfo" and key not in _DOCS and key != "name"
                self.record(p, breaking, f"Changed {key}")


def diff_server_snapshots(
    baseline: ServerContractSnapshot, candidate: ServerContractSnapshot
) -> ContractDiffReport:
    diff = _Comparison()
    for snapshot in (baseline, candidate):
        ServerContractSnapshot.model_validate(snapshot)
    diff.descriptor("/serverInfo", baseline.serverInfo, candidate.serverInfo, "serverInfo")
    diff.descriptor("/capabilities", baseline.capabilities, candidate.capabilities, "capabilities")
    for key, identity in COLLECTIONS.items():
        left = {v[identity]: v for v in getattr(baseline, key)}
        right = {v[identity]: v for v in getattr(candidate, key)}
        for name in sorted(left.keys() | right.keys()):
            path = _path("/" + key, name)
            if name not in left or name not in right:
                diff.record(
                    path, name not in right, "Added entry" if name in right else "Removed entry"
                )
            else:
                diff.descriptor(path, left[name], right[name], key)
    return ContractDiffReport(
        baseline_fingerprint=baseline.fingerprint,
        candidate_fingerprint=candidate.fingerprint,
        changes=tuple(diff.changes),
    )
