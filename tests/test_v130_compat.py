import hashlib
import json
from pathlib import Path

import pytest

from mcp_conformance_kit import (
    RESOURCE_FAULTS,
    CheckStatus,
    ResourcesTrace,
    canonical_json,
    check_resources_conformance,
    export_artifact_schemas,
    reference_resources_trace,
    write_schema_bundle,
)
from mcp_conformance_kit._benchmark import EXPECTED_SHA256, RELEASE_120_SHA256, RELEASE_130_SHA256
from mcp_conformance_kit.cli import main


def test_candidate_b_published_bytes():
    suite = Path(__file__).with_name("test_resources_conformance_cand_b.py")
    assert hashlib.sha256(suite.read_bytes()).hexdigest() == (
        "2dbb4f07dca94d3893b91bac5ef7e9362c229401b3db641d677bca86d84e395c"
    )


def test_schema_bundle_preserves_published_bytes(tmp_path):
    frozen = {
        "1.0.0": "20656618dbd252f3d6f85f73b6b825866142a6417679287bdca6f7689e230481",
        "1.1.0": "6ac706588b5693af5021a0ea92c34045619a032a861c0cd327d16cef4826b579",
        "1.2.0": "0cb1d00b4f9f106c496dee2ebcb2d3f44f4b9150a2a42d8d248bebaebacac540",
    }
    repo = Path(__file__).resolve().parents[1] / "schemas"
    index = write_schema_bundle(tmp_path, profile="1.3.0")
    published_index = json.loads((repo / "index.json").read_bytes())
    assert {name: published_index[name] for name in index} == index
    for name, digest in index.items():
        assert hashlib.sha256((repo / name).read_bytes()).hexdigest() == digest
    for version, digest in frozen.items():
        name = f"artifact-schemas-{version}.json"
        published = (repo / name).read_bytes()
        assert hashlib.sha256(published).hexdigest() == digest
        assert (tmp_path / name).read_bytes() == published

    bundle = "artifact-schemas-1.3.0.json"
    assert (tmp_path / bundle).read_bytes() == (repo / bundle).read_bytes()
    current = json.loads((tmp_path / bundle).read_bytes())
    previous = export_artifact_schemas(profile="1.2.0")
    assert len(index) == len(current) == 16
    assert {k: current[k] for k in previous} == previous
    assert current.keys() - previous.keys() == {
        "ResourcesTrace.schema.json",
        "ResourcesConformanceReport.schema.json",
    }
    trace_fields = current["ResourcesTrace.schema.json"]["properties"]
    assert trace_fields["capabilities"]["additionalProperties"] is True
    report = current["ResourcesConformanceReport.schema.json"]
    assert (
        set(report["required"]) == set(report["properties"]) == {"findings", "failures", "sha256"}
    )


@pytest.mark.parametrize("fault", [None, *RESOURCE_FAULTS])
def test_reference_resource_traces(fault):
    trace = reference_resources_trace(fault)
    wire = canonical_json(trace)
    assert wire == canonical_json(reference_resources_trace(fault))
    assert ResourcesTrace.model_validate_json(wire) == trace
    report = check_resources_conformance(trace)
    if fault is None:
        assert report.failures == 0
        assert (
            {f.rule for f in report.findings if f.status == CheckStatus.PASS}
            == {f"RES-{n:03d}" for n in range(1, 11)}
            == set(RESOURCE_FAULTS)
        )
    else:
        assert [f.rule for f in report.findings if f.status == CheckStatus.FAIL] == [fault]


def test_unknown_resource_fault():
    with pytest.raises(ValueError):
        reference_resources_trace("RES-011")


@pytest.mark.parametrize(
    ("method", "rule"),
    [
        ("resources/list", "RES-002"),
        ("resources/templates/list", "RES-004"),
        ("resources/read", "RES-005"),
        ("resources/subscribe", "RES-007"),
        ("resources/unsubscribe", "RES-007"),
        ("prompts/list", "RES-009"),
        ("prompts/get", "RES-010"),
    ],
)
def test_missing_reply_roundtrip_and_finding(method, rule):
    trace = ResourcesTrace.model_validate(
        {
            "capabilities": {"resources": {"subscribe": True}, "prompts": {}},
            "events": [{"method": method}],
        }
    )
    payload = json.loads(canonical_json(trace))
    assert {"result", "error"}.isdisjoint(payload["events"][0])
    assert rule in {
        f.rule
        for f in check_resources_conformance(payload).findings
        if f.status == CheckStatus.FAIL
    }


@pytest.mark.parametrize(("fault", "status"), [(None, 0), ("RES-010", 1)])
def test_check_resources_cli(tmp_path, capsys, fault, status):
    src, out = tmp_path / "trace.json", tmp_path / "report.json"
    trace = reference_resources_trace(fault)
    src.write_bytes(canonical_json(trace).encode("ascii"))
    report = canonical_json(check_resources_conformance(trace).as_document()) + "\n"
    command = ["check-resources", "--trace", str(src)]
    assert main(command) == status
    assert capsys.readouterr().out == report
    assert main([*command, "--out", str(out)]) == status
    assert capsys.readouterr().out == ""
    assert out.read_bytes() == report.encode("ascii")


def test_check_resources_cli_invalid_input(tmp_path, capsys):
    src, out = tmp_path / "trace.json", tmp_path / "report.json"
    command = ["check-resources", "--trace", str(src), "--out", str(out)]
    out.write_bytes(b"previous report")
    assert main(command) == 2
    src.write_bytes(b'{"events":[]}')
    assert main(command) == 2
    assert "Invalid resources trace structure" in capsys.readouterr().err
    src.write_bytes(b"[]")
    assert main(command) == 2
    assert out.read_bytes() == b"previous report"


@pytest.mark.parametrize(
    ("profile", "count", "digest"),
    [
        ("1.1.0", 12, EXPECTED_SHA256),
        ("1.2.0", 14, RELEASE_120_SHA256),
        ("1.3.0", 16, RELEASE_130_SHA256),
    ],
)
def test_pinned_benchmark_profiles(profile, count, digest, capsys):
    assert main(["benchmark", "--profile", profile, "--check", "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["sha256"] == digest
    assert len(summary["scenarios"] + summary["extended_scenarios"]) == count
