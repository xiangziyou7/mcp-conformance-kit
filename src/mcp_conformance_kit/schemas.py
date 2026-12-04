"""Portable Draft 2020-12 schemas and a digest index over their exact file bytes."""

from __future__ import annotations

import hashlib
from pathlib import Path

from ._core import KIT_VERSION, ConformanceFinding, ConformanceModel, SuiteResult, canonical_json
from .auth_conformance import AuthConformanceReport
from .extensions_conformance import ExtensionsConformanceReport, ExtensionsTrace
from .schema_diff import ContractDiffReport, ServerContractSnapshot
from .security_checks import SecurityAuditReport
from .stress import StressReport
from .transport import Frame

DIALECT = "https://json-schema.org/draft/2020-12/schema"
BUNDLE_NAME = f"artifact-schemas-{KIT_VERSION}.json"
PROFILES = ("1.1.0", "1.2.0")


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


def export_artifact_schemas(*, profile: str = "1.1.0") -> dict[str, Frame]:
    if profile not in PROFILES:
        raise ValueError("Unknown schema profile")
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
    if profile == "1.2.0":
        for extension_model in (ExtensionsTrace, ExtensionsConformanceReport):
            filename = extension_model.__name__ + ".schema.json"
            extension_schema = extension_model.model_json_schema()
            if extension_model is ExtensionsTrace:
                extension_schema["properties"]["capabilities"]["additionalProperties"] = True
            else:
                extension_schema["properties"].update(
                    failures={"type": "integer", "minimum": 0},
                    sha256={"type": "string", "pattern": "^[a-f0-9]{64}$"},
                )
                extension_schema["required"].extend(("failures", "sha256"))
            schemas[filename] = {"$schema": DIALECT, "$id": filename, **extension_schema}
    return schemas


def write_schema_bundle(out_dir: str | Path, *, profile: str = "1.1.0") -> dict[str, str]:
    schemas = export_artifact_schemas(profile=profile)
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    index = {}
    for name, document in schemas.items():
        data = (canonical_json(document) + "\n").encode("ascii")
        (directory / name).write_bytes(data)
        index[name] = hashlib.sha256(data).hexdigest()
    (directory / "index.json").write_bytes((canonical_json(index) + "\n").encode("ascii"))
    if profile == "1.2.0":
        (directory / BUNDLE_NAME).write_bytes((canonical_json(schemas) + "\n").encode("ascii"))
    previous = {
        k: v
        for k, v in schemas.items()
        if k not in ("ExtensionsTrace.schema.json", "ExtensionsConformanceReport.schema.json")
    }
    (directory / "artifact-schemas-1.1.0.json").write_bytes(
        (canonical_json(previous) + "\n").encode("ascii")
    )
    legacy = directory / "artifact-schemas-1.0.0.json"
    if not legacy.exists():
        original = {
            k: v
            for k, v in previous.items()
            if k not in ("AuthConformanceReport.schema.json", "SecurityAuditReport.schema.json")
        }
        legacy.write_bytes((canonical_json(original) + "\n").encode("ascii"))
    return index
