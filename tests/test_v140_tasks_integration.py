import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import mcp_conformance_kit as kit
from mcp_conformance_kit import tasks_conformance
from mcp_conformance_kit.cli import main

ROOT = Path(__file__).resolve().parents[1]
BUNDLES = {
    "1.0.0": "20656618dbd252f3d6f85f73b6b825866142a6417679287bdca6f7689e230481",
    "1.1.0": "6ac706588b5693af5021a0ea92c34045619a032a861c0cd327d16cef4826b579",
    "1.2.0": "0cb1d00b4f9f106c496dee2ebcb2d3f44f4b9150a2a42d8d248bebaebacac540",
    "1.3.0": "46bdc47d49e8534693f90135d7f0fa00c9ce85054e17712279051e5c8b2c9e95",
}
BENCHMARKS = [
    ("1.1.0", 12, "4bb9bea27fe49ce07d775837c73a96cc6ae9a2a006845ad914e8971116f602f5"),
    ("1.2.0", 14, "431666331d15ee988ea12d766f0d5d53356917c14bc309840b439888874ea21b"),
    ("1.3.0", 16, "189118f19c2f8ba9702a3f94e7c72729c811542723ff6aab0478aa98945e452e"),
    ("1.4.0", 18, "599f7af8ba06811a7975bd506f5a50a29f440de12b23aba0019e5c15e70ae3e5"),
]


def test_public_tasks_api_and_version():
    assert kit.__version__ == "1.4.0"
    assert set(tasks_conformance.__all__) <= set(kit.__all__)
    for name in tasks_conformance.__all__:
        assert getattr(kit, name) is getattr(tasks_conformance, name)


@pytest.mark.parametrize("fault", [None, *kit.TASK_FAULTS])
def test_cli_emits_verifiable_canonical_report(tmp_path, capsys, fault):
    trace = kit.reference_tasks_trace(fault)
    src, out = tmp_path / "trace.json", tmp_path / "report.json"
    src.write_bytes(kit.canonical_json(trace).encode("ascii"))
    args = ["check-tasks", "--trace", str(src)]
    assert main(args) == int(fault is not None)
    captured = capsys.readouterr()
    assert not captured.err
    report = kit.TasksConformanceReport.model_validate_json(captured.out)
    assert kit.verify_tasks_conformance_report(report)
    assert report.failed_rules == (() if fault is None else (fault,))
    assert captured.out == kit.canonical_json(report) + "\n"
    assert main([*args, "--out", str(out)]) == int(fault is not None)
    assert capsys.readouterr().out == ""
    assert out.read_bytes() == captured.out.encode("ascii")


def test_cli_checks_null_ttl_and_invalid_declaration(tmp_path, capsys):
    src = tmp_path / "trace.json"
    events = [
        {
            "direction": "client_to_server",
            "timestamp_ms": 0,
            "message": {"id": 1, "method": "tasks/create"},
        },
        {
            "direction": "server_to_client",
            "timestamp_ms": 2,
            "message": {
                "id": 1,
                "result": {"task": {"taskId": "demo", "status": "working", "ttl": None}},
            },
        },
    ]
    args = ["check-tasks", "--trace", str(src)]
    for params, rules in [({}, []), ({"_meta": {"progressToken": None}}, ["TASK-010"])]:
        events[0]["message"]["params"] = params
        src.write_text(json.dumps({"server_name": "demo", "events": events}), encoding="utf-8")
        assert main(args) == int(bool(rules))
        assert json.loads(capsys.readouterr().out)["failed_rules"] == rules


@pytest.mark.parametrize(
    "wire", [None, b"{", b"[]", b'{"server_name":"x"}', b'{"events":[],"events":[]}']
)
def test_cli_input_errors_preserve_prior_report(tmp_path, capsys, wire):
    src, out = tmp_path / "trace.json", tmp_path / "report.json"
    out.write_bytes(b"previous report")
    if wire is not None:
        src.write_bytes(wire)
    assert main(["check-tasks", "--trace", str(src), "--out", str(out)]) == 2
    captured = capsys.readouterr()
    assert captured.err and captured.out == ""
    assert out.read_bytes() == b"previous report"


def test_cli_output_io_error(tmp_path, capsys):
    src = tmp_path / "trace.json"
    src.write_bytes(kit.canonical_json(kit.reference_tasks_trace()).encode("ascii"))
    assert main(["check-tasks", "--trace", str(src), "--out", str(tmp_path)]) == 2
    assert capsys.readouterr().err


def test_cli_missing_trace_option(capsys):
    with pytest.raises(SystemExit) as error:
        main(["check-tasks"])
    assert error.value.code == 2 and "--trace" in capsys.readouterr().err


def test_schema_export_exact_bytes_index_and_models(tmp_path):
    repo = ROOT / "schemas"
    assert main(["export-schemas", "--profile", "1.4.0", "--out-dir", str(tmp_path)]) == 0
    for version, digest in BUNDLES.items():
        name = f"artifact-schemas-{version}.json"
        data = (tmp_path / name).read_bytes()
        assert data == (repo / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest
    for name in ("artifact-schemas-1.4.0.json", "index.json"):
        assert (tmp_path / name).read_bytes() == (repo / name).read_bytes()
    index = json.loads((tmp_path / "index.json").read_bytes())
    bundle = json.loads((tmp_path / "artifact-schemas-1.4.0.json").read_bytes())
    old = json.loads((repo / "artifact-schemas-1.3.0.json").read_bytes())
    assert len(index) == 18 and index.keys() == bundle.keys()
    assert {k: bundle[k] for k in old} == old
    assert bundle.keys() - old.keys() == {
        "TasksTrace.schema.json",
        "TasksConformanceReport.schema.json",
    }
    for name, digest in index.items():
        data = (tmp_path / name).read_bytes()
        assert data == (repo / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest
        assert json.loads(data) == bundle[name]
    trace = kit.reference_tasks_trace()
    for model in (trace, kit.check_tasks_conformance(trace, strict=True)):
        schema = bundle[type(model).__name__ + ".schema.json"]
        assert set(schema["required"]) <= model.model_dump().keys() == schema["properties"].keys()


@pytest.mark.parametrize(("version", "count", "digest"), BENCHMARKS)
def test_verified_benchmark_profiles(version, count, digest, capsys):
    assert main(["benchmark", "--profile", version, "--check", "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    entries = summary["scenarios"] + summary["extended_scenarios"]
    assert len(entries) == count and all(row["passed"] for row in entries)
    assert summary["sha256"] == kit.sha256_canonical({"scenarios": entries}) == digest
    if version == "1.4.0":
        assert {"detected=10/10", "false_positives=0", *kit.TASK_FAULTS} <= set(
            entries[-2]["evidence"]
        )
        assert "rehashed false verdict rejected=1" in entries[-1]["evidence"]


def test_html_scorecard_includes_per_rule_fixture_results(tmp_path):
    path = tmp_path / "tasks.html"
    assert main(["report", "--profile", "1.4.0", "--from-benchmark", "--out", str(path)]) == 0
    html = path.read_text(encoding="utf-8")
    assert BENCHMARKS[-1][2] in html and "S18_tasks_report_integrity" in html
    main_node = ET.fromstring(html[html.index("<main>") : html.index("</main>") + 7])
    chart = main_node.find("./section/svg[@aria-label='Tasks and progress']")
    assert chart is not None
    assert [label.text for label in chart.findall("text")] == [
        text for rule in kit.TASK_FAULTS for text in (rule + " fixture detected", "1")
    ]
