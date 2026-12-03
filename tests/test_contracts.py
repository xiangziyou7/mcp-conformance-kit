import hashlib
import json
import sys
from pathlib import Path

import pytest

from mcp_conformance_kit import (
    InMemoryServerTransport,
    ServerContractSnapshot,
    canonical_json,
    capture_server_snapshot,
    diff_server_snapshots,
    export_artifact_schemas,
    sha256_canonical,
    write_schema_bundle,
)
from mcp_conformance_kit.cli import main
from mcp_conformance_kit.reference_servers import CompliantReferenceServer, FaultyReferenceServer


def snapshot(server=None):
    return capture_server_snapshot(InMemoryServerTransport(server or CompliantReferenceServer()))


def tool_snapshot(schema, field):
    server = CompliantReferenceServer()
    server.collections["tools"][0][field] = schema
    return snapshot(server)


@pytest.mark.parametrize("field", ["inputSchema", "outputSchema"])
@pytest.mark.parametrize(
    ("before", "after", "input_breaks", "output_breaks"),
    [
        ({"type": "number"}, {"type": "integer"}, True, False),
        ({"type": "integer"}, {"type": "number"}, False, True),
        ({"type": ["string", "null"]}, {"type": "string"}, True, False),
        ({}, {"type": "string"}, True, False),
        ({"type": "string"}, {}, False, True),
        ({"type": "number"}, {"type": ["number", "integer"]}, False, False),
        ({"enum": ["a"]}, {"enum": ["a", "b"]}, False, True),
        ({"enum": [1, False]}, {"enum": [1.0]}, True, False),
        ({"enum": [{"x": 1}]}, {"enum": [{"x": True}]}, True, True),
        ({"enum": [1, 2]}, {"enum": [2, 1]}, False, False),
        ({"minimum": 1}, {"minimum": 2}, True, False),
        ({"maximum": 1}, {"maximum": 2}, False, True),
        ({"multipleOf": 0.25}, {"multipleOf": 0.5}, True, False),
        ({"maxLength": 2}, {"maxLength": 1}, True, False),
        ({"uniqueItems": False}, {"uniqueItems": True}, True, False),
        ({"const": "a"}, {"const": "b"}, True, True),
        ({"items": True}, {"items": False}, True, False),
        ({"additionalProperties": True}, {"additionalProperties": False}, True, False),
        ({"description": "old"}, {"description": "new"}, False, False),
        ({"examples": [1]}, {"examples": [2]}, False, False),
        ({"pattern": "a"}, {"pattern": "b"}, True, True),
        ({"properties": {}}, {}, False, False),
    ],
)
def test_nested_schema_variance(before, after, field, input_breaks, output_breaks):
    def model(node):
        return tool_snapshot({"type": "object", "properties": {"a/b~": node}}, field)

    report = diff_server_snapshots(model(before), model(after))
    assert report.changes
    assert report.has_breaking == (input_breaks if field == "inputSchema" else output_breaks)
    assert all(c.path.startswith(f"/tools/echo/{field}/properties/a~1b~0/") for c in report.changes)


@pytest.mark.parametrize("collection", ["resources", "prompts", "tools"])
def test_inventory_identity_and_pagination(collection):
    server = CompliantReferenceServer()
    original = snapshot(server)
    server.collections[collection].reverse()
    assert snapshot(server) == original
    server.collections[collection].pop()
    reduced = snapshot(server)
    assert reduced.fingerprint != original.fingerprint
    assert diff_server_snapshots(original, reduced).has_breaking
    assert not diff_server_snapshots(reduced, original).has_breaking


@pytest.mark.parametrize(
    "defect", ["stringified-id", "duplicate-tool", "cursor-loop", "cancel-response"]
)
def test_capture_requires_complete_advertised_inventory(defect):
    server = FaultyReferenceServer(defect)
    if defect == "cancel-response":
        assert snapshot(server) == snapshot()
    else:
        with pytest.raises(ValueError):
            snapshot(server)


@pytest.mark.parametrize("required", [True, False])
@pytest.mark.parametrize("kind", ["prompts", "tools"])
def test_new_parameter_classification(kind, required):
    before = snapshot()
    server = CompliantReferenceServer()
    item = server.collections[kind][0]
    if kind == "prompts":
        item["arguments"] = [{"name": "added", "required": required}]
    else:
        schema = item["inputSchema"]
        schema["properties"]["added"] = {"type": "number"}
        if required:
            schema["required"].append("added")
    changes = diff_server_snapshots(before, snapshot(server))
    assert changes.changes and changes.has_breaking == required


def test_snapshot_is_read_only_discovery_and_missing_capability_is_breaking():
    methods = []
    server = CompliantReferenceServer()
    del server.collections["resources"]

    def record(frame):
        methods.append(frame["method"])
        return server(frame)

    reduced = snapshot(record)
    assert set(methods) == {"initialize", "notifications/initialized", "tools/list", "prompts/list"}
    assert reduced.resources == ()
    changes = diff_server_snapshots(snapshot(), reduced).changes
    assert any(c.breaking and c.path == "/capabilities/resources" for c in changes)


def test_snapshot_tampering_roundtrip_and_digest():
    model = snapshot()
    assert ServerContractSnapshot.model_validate_json(canonical_json(model)) == model
    body = model.model_dump(mode="json")
    digest = body.pop("fingerprint")
    assert digest == sha256_canonical(body)
    body["resources"][0]["name"] = "Changed"
    with pytest.raises(ValueError, match="fingerprint"):
        ServerContractSnapshot.model_validate({**body, "fingerprint": digest})
    model.tools[0]["description"] = "Changed"
    with pytest.raises(ValueError, match="fingerprint"):
        diff_server_snapshots(model, snapshot())


def test_schema_bundle_bytes(tmp_path):
    docs = export_artifact_schemas()
    expected = {
        name + ".schema.json"
        for name in (
            "SuiteResult",
            "ConformanceFinding",
            "ServerContractSnapshot",
            "ContractDiffReport",
            "ConformanceReport",
            "HttpConformanceReport",
            "StressReport",
            "BenchmarkSummary",
            "SarifSummary",
            "SchemaIndex",
            "AuthConformanceReport",
            "SecurityAuditReport",
        )
    }
    assert set(docs) == expected
    index = write_schema_bundle(tmp_path)
    assert set(index) == expected
    for name, schema in docs.items():
        data = (tmp_path / name).read_bytes()
        assert data == (canonical_json(schema) + "\n").encode("ascii")
        assert hashlib.sha256(data).hexdigest() == index[name]
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["additionalProperties"] is False
    manifest = (canonical_json(index) + "\n").encode("ascii")
    assert (tmp_path / "index.json").read_bytes() == manifest
    name = "artifact-schemas-1.1.0.json"
    frozen = (Path(__file__).resolve().parents[1] / "schemas" / name).read_bytes()
    assert (tmp_path / name).read_bytes() == frozen == (canonical_json(docs) + "\n").encode("ascii")
    assert main(["export-schemas", "--out-dir", str(tmp_path)]) == 0
    assert (tmp_path / "index.json").read_bytes() == manifest


def test_cli_snapshot_and_gate(tmp_path, capsys):
    path, other = (tmp_path / name for name in ("baseline", "candidate"))
    command = [sys.executable, "-m", "mcp_conformance_kit.reference_servers"]
    assert main(["snapshot-stdio", "--cmd", *command, "--out", str(path)]) == 0
    original = snapshot()
    assert path.read_bytes() == (canonical_json(original) + "\n").encode("ascii")
    assert original.fingerprint in capsys.readouterr().out
    server = CompliantReferenceServer()
    server.collections["tools"].clear()
    other.write_bytes(canonical_json(snapshot(server)).encode("ascii"))
    args = ["diff-contracts", "--baseline", str(path), "--candidate", str(other)]
    assert main([*args, "--json"]) == 0
    assert all(c["breaking"] for c in json.loads(capsys.readouterr().out)["changes"])
    assert main([*args, "--fail-on-breaking"]) == 1
    assert (
        main(
            [
                "diff-contracts",
                "--baseline",
                str(other),
                "--candidate",
                str(path),
                "--fail-on-breaking",
            ]
        )
        == 0
    )
    other.write_bytes(b"{}")
    assert main(args) == 2


def test_removed_output_schema_and_nested_capability_flag():
    def capture(enabled):
        server = CompliantReferenceServer()
        if not enabled:
            del server.collections["tools"][0]["outputSchema"]

        def handle(frame):
            reply = server(frame)
            if frame["method"] == "initialize":
                reply["result"]["capabilities"]["resources"]["subscribe"] = enabled
            return reply

        return snapshot(handle)

    before, after = capture(True), capture(False)
    report = diff_server_snapshots(before, after)
    assert {c.path for c in report.changes if c.breaking} == {
        "/tools/echo/outputSchema",
        "/capabilities/resources/subscribe",
    }
    assert not diff_server_snapshots(after, before).has_breaking


def test_failed_snapshot_preserves_previous_artifact(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_bytes(b"previous snapshot")
    assert (
        main(
            [
                "snapshot-stdio",
                "--out",
                str(path),
                "--cmd",
                "--",
                sys.executable,
                "-m",
                "mcp_conformance_kit.reference_servers",
                "--defect",
                "cursor-loop",
            ]
        )
        == 2
    )
    assert path.read_bytes() == b"previous snapshot"


def test_benchmark_wire_format_covers_all_scenarios(capsys):
    assert main(["benchmark", "--json", "--check"]) == 0
    output = json.loads(capsys.readouterr().out)
    scenarios = output["scenarios"] + output["extended_scenarios"]
    assert len(scenarios) == 12 and all(s["passed"] for s in scenarios)
    assert "detected=15/15" in scenarios[6]["evidence"]
    assert "detected=20/20" in scenarios[9]["evidence"]
    assert sha256_canonical({"scenarios": scenarios}) == output["sha256"]
