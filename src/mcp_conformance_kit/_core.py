"""Stable wire encoding and immutable, portable verification results."""

from __future__ import annotations

import hashlib
import json
import math
from enum import StrEnum
from typing import Any, NoReturn

from pydantic import BaseModel, ConfigDict

KIT_VERSION = "1.4.0"


class ConformanceModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class JsonValueError(ValueError):
    """Invalid wire representation."""


def _json_value(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise JsonValueError("JSON object keys must be strings")
            _json_value(item)
    elif isinstance(value, list):
        for item in value:
            _json_value(item)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("JSON numbers must be finite")
    elif value is not None and not isinstance(value, (str, int, bool)):
        raise ValueError("Value does not have a JSON representation")


def canonical_json(value: Any) -> str:
    if isinstance(value, ConformanceModel):
        value = value.model_dump(mode="json")
    _json_value(value)
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    )


def sha256_canonical(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("ascii")).hexdigest()


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON object member")
    return result


def _nonfinite(token: str) -> NoReturn:
    raise ValueError("Non-finite JSON number")


def decode_object(data: bytes) -> dict[str, Any]:
    value = json.loads(data.decode("utf-8"), object_pairs_hook=_object, parse_constant=_nonfinite)
    _json_value(value)
    if not isinstance(value, dict):
        raise JsonValueError("Expected a JSON object")
    return value


class CheckSeverity(StrEnum):
    REQUIRED = "required"
    RECOMMENDED = "recommended"
    ADVISORY = "advisory"


class CheckStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"


class ConformanceFinding(ConformanceModel):
    rule: str
    subject: str
    status: CheckStatus
    severity: CheckSeverity = CheckSeverity.REQUIRED
    message: str


class SuiteResult(ConformanceModel):
    findings: tuple[ConformanceFinding, ...]

    @property
    def failures(self) -> int:
        return sum(row.status == CheckStatus.FAIL for row in self.findings)

    @property
    def digest(self) -> str:
        return sha256_canonical(self)


class Ledger:
    def __init__(self) -> None:
        self.rows: list[ConformanceFinding] = []

    def check(self, rule: str, subject: str, ok: bool, problem: str) -> bool:
        self.rows.append(
            ConformanceFinding(
                rule=rule,
                subject=subject,
                status=CheckStatus.PASS if ok else CheckStatus.FAIL,
                message="Passed" if ok else problem,
            )
        )
        return ok

    def skip(self, rule: str, subject: str, reason: str) -> None:
        self.rows.append(
            ConformanceFinding(rule=rule, subject=subject, status=CheckStatus.SKIP, message=reason)
        )

    def result(self) -> SuiteResult:
        return SuiteResult(findings=tuple(self.rows))
