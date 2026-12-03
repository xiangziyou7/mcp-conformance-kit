"""Portable Draft 2020-12 schemas and a digest index over their exact file bytes."""

from __future__ import annotations

import hashlib
from pathlib import Path

from ._core import KIT_VERSION, ConformanceFinding, ConformanceModel, SuiteResult, canonical_json
from .auth_conformance import AuthConformanceReport
from .schema_diff import ContractDiffReport, ServerContractSnapshot
from .security_checks import SecurityAuditReport
from .stress import StressReport
from .transport import Frame

DIALECT = "https://json-schema.org/draft/2020-12/schema"
BUNDLE_NAME = f"artifact-schemas-{KIT_VERSION}.json"


class Scenario(ConformanceModel):
    name: str
    passed: bool
    evidence: tuple[str, ...]


class BenchmarkSummary(ConformanceModel):
    sha256: str
    scenarios: tuple[Scenario, ...]
    extended_scenarios: tuple[Scenario, ...]


def _object(**properties: Frame) -> Frame:
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def _array(item: Frame) -> Frame:
    return {"type": "array", "items": item}


def _sarif() -> Frame:
    string = {"type": "string"}
    driver = _object(name=string, version=string, rules=_array(_object(id=string)))
    location = _object(
        physicalLocation=_object(artifactLocation=_object(uri=string)),
        logicalLocations=_array(_object(fullyQualifiedName=string)),
    )
    result = _object(
        ruleId=string,
        level={"enum": ["error", "warning", "note"]},
        message=_object(text=string),
        locations=_array(location),
    )
    return _object(
        version={"const": "2.1.0"},
        runs=_array(_object(tool=_object(driver=driver), results=_array(result))),
    )


def export_artifact_schemas() -> dict[str, Frame]:
    schemas = {}
    for model in (
        SuiteResult,
        ConformanceFinding,
        ServerContractSnapshot,
        ContractDiffReport,
        StressReport,
        BenchmarkSummary,
        AuthConformanceReport,
        SecurityAuditReport,
    ):
        filename = model.__name__ + ".schema.json"
        schema = model.model_json_schema()
        if model is ServerContractSnapshot:
            # Pydantic releases differ in how they spell an unconstrained mapping.
            for field in ("serverInfo", "capabilities"):
                schema["properties"][field]["additionalProperties"] = True
            for field in ("tools", "resources", "prompts"):
                schema["properties"][field]["items"]["additionalProperties"] = True
        schemas[filename] = {"$schema": DIALECT, "$id": filename, **schema}
    for name, document in (
        ("ConformanceReport", SuiteResult.model_json_schema()),
        ("HttpConformanceReport", SuiteResult.model_json_schema()),
        ("SarifSummary", _sarif()),
        (
            "SchemaIndex",
            {
                "type": "object",
                "minProperties": 1,
                "additionalProperties": False,
                "patternProperties": {
                    r"^[A-Za-z]+\.schema\.json$": {"type": "string", "pattern": "^[a-f0-9]{64}$"}
                },
            },
        ),
    ):
        filename = name + ".schema.json"
        schemas[filename] = {"$schema": DIALECT, "$id": filename, **document, "title": name}
    for name in (
        "ConformanceReport",
        "HttpConformanceReport",
        "StressReport",
        "AuthConformanceReport",
        "SecurityAuditReport",
    ):
        fields = schemas[name + ".schema.json"]["properties"]
        fields["failures"] = {"type": "integer", "minimum": 0}
        fields["sha256"] = {"type": "string", "pattern": "^[a-f0-9]{64}$"}
    return schemas


def write_schema_bundle(out_dir: str | Path) -> dict[str, str]:
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    index = {}
    schemas = export_artifact_schemas()
    for name, document in schemas.items():
        data = (canonical_json(document) + "\n").encode("ascii")
        (directory / name).write_bytes(data)
        index[name] = hashlib.sha256(data).hexdigest()
    (directory / "index.json").write_bytes((canonical_json(index) + "\n").encode("ascii"))
    (directory / BUNDLE_NAME).write_bytes((canonical_json(schemas) + "\n").encode("ascii"))
    legacy = directory / "artifact-schemas-1.0.0.json"
    if not legacy.exists():
        original = {
            k: v
            for k, v in schemas.items()
            if k not in ("AuthConformanceReport.schema.json", "SecurityAuditReport.schema.json")
        }
        legacy.write_bytes((canonical_json(original) + "\n").encode("ascii"))
    return index
