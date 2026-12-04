"""Portable Draft 2020-12 schemas and a digest index over their exact file bytes."""

from __future__ import annotations

import hashlib
from pathlib import Path

from ._core import KIT_VERSION, ConformanceFinding, ConformanceModel, SuiteResult, canonical_json
from .auth_conformance import AuthConformanceReport
from .extensions_conformance import ExtensionsConformanceReport, ExtensionsTrace
from .resources_conformance import ResourcesConformanceReport, ResourcesTrace
from .schema_diff import ContractDiffReport, ServerContractSnapshot
from .security_checks import SecurityAuditReport
from .stress import StressReport
from .tasks_conformance import TasksConformanceReport, TasksTrace
from .transport import Frame

DIALECT = "https://json-schema.org/draft/2020-12/schema"
BUNDLE_NAME = f"artifact-schemas-{KIT_VERSION}.json"
PROFILES = ("1.1.0", "1.2.0", "1.3.0", "1.4.0")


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
    trace_models: list[type[ConformanceModel]] = []
    if profile in PROFILES[1:]:
        trace_models.extend((ExtensionsTrace, ExtensionsConformanceReport))
    if profile in PROFILES[2:]:
        trace_models.extend((ResourcesTrace, ResourcesConformanceReport))
    if profile == "1.4.0":
        trace_models.extend((TasksTrace, TasksConformanceReport))
    for trace_model in trace_models:
        filename = trace_model.__name__ + ".schema.json"
        schema = trace_model.model_json_schema()
        if trace_model in (ExtensionsTrace, ResourcesTrace):
            schema["properties"]["capabilities"]["additionalProperties"] = True
        elif trace_model is TasksTrace:
            schema["$defs"]["TaskTraceEvent"]["properties"]["message"]["additionalProperties"] = (
                True
            )
        elif trace_model in (ExtensionsConformanceReport, ResourcesConformanceReport):
            schema["properties"].update(
                failures={"type": "integer", "minimum": 0},
                sha256={"type": "string", "pattern": "^[a-f0-9]{64}$"},
            )
            schema["required"].extend(("failures", "sha256"))
        schemas[filename] = {"$schema": DIALECT, "$id": filename, **schema}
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
    for version in PROFILES:
        bundle = schemas if version == profile else export_artifact_schemas(profile=version)
        path = directory / f"artifact-schemas-{version}.json"
        path.write_bytes((canonical_json(bundle) + "\n").encode("ascii"))
        if version == profile:
            break
    legacy = directory / "artifact-schemas-1.0.0.json"
    if not legacy.exists():
        original = {
            k: v
            for k, v in export_artifact_schemas(profile="1.1.0").items()
            if k not in ("AuthConformanceReport.schema.json", "SecurityAuditReport.schema.json")
        }
        legacy.write_bytes((canonical_json(original) + "\n").encode("ascii"))
    return index
