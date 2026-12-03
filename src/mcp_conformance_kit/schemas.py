"""Portable Draft 2020-12 schemas and a digest index over their exact file bytes."""

from __future__ import annotations

import hashlib
from pathlib import Path

from ._core import ConformanceFinding, SuiteResult, canonical_json
from .schema_diff import ContractDiffReport, ServerContractSnapshot
from .transport import Frame

DIALECT = "https://json-schema.org/draft/2020-12/schema"


def export_artifact_schemas() -> dict[str, Frame]:
    schemas = {}
    for model in (SuiteResult, ConformanceFinding, ServerContractSnapshot, ContractDiffReport):
        filename = model.__name__ + ".schema.json"
        schema = model.model_json_schema()
        if model is ServerContractSnapshot:
            # Pydantic releases differ in how they spell an unconstrained mapping.
            for field in ("serverInfo", "capabilities"):
                schema["properties"][field]["additionalProperties"] = True
            for field in ("tools", "resources", "prompts"):
                schema["properties"][field]["items"]["additionalProperties"] = True
        schemas[filename] = {"$schema": DIALECT, "$id": filename, **schema}
    return schemas


def write_schema_bundle(out_dir: str | Path) -> dict[str, str]:
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    index = {}
    for name, document in export_artifact_schemas().items():
        data = (canonical_json(document) + "\n").encode("ascii")
        (directory / name).write_bytes(data)
        index[name] = hashlib.sha256(data).hexdigest()
    (directory / "index.json").write_bytes((canonical_json(index) + "\n").encode("ascii"))
    return index
