import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from mcp_conformance_kit import (
    EXTENSION_FAULTS,
    CheckStatus,
    ExtensionsTrace,
    canonical_json,
    export_artifact_schemas,
    reference_extensions_trace,
    run_extensions_conformance,
    sha256_canonical,
    write_schema_bundle,
)
from mcp_conformance_kit.cli import main


def failures(trace):
    return [
        r.rule for r in run_extensions_conformance(trace).findings if r.status == CheckStatus.FAIL
    ]


def one(index):
    trace = reference_extensions_trace()
    event = trace["events"][index]
    trace["events"] = [event]
    return trace, event


def test_compliant_trace_exercises_every_rule_and_roundtrips():
    trace = ExtensionsTrace.model_validate(reference_extensions_trace())
    report = run_extensions_conformance(trace)
    assert {r.rule for r in report.findings} == set(EXTENSION_FAULTS)
    assert all(r.status == CheckStatus.PASS for r in report.findings)
    assert run_extensions_conformance(json.loads(canonical_json(trace))) == report
    assert report.digest == sha256_canonical({"findings": report.as_document()["findings"]})


@pytest.mark.parametrize("rule", EXTENSION_FAULTS)
def test_fault_fixture_is_independent_and_specific(rule):
    fixture = reference_extensions_trace(rule)
    before = canonical_json(fixture)
    assert failures(fixture) == [rule]
    assert before == canonical_json(fixture) == canonical_json(reference_extensions_trace(rule))
    assert failures(reference_extensions_trace()) == []


@pytest.mark.parametrize(
    ("index", "cap", "rule"),
    [(0, "sampling", "EXT-001"), (1, "elicitation", "EXT-004"), (2, "roots", "EXT-008")],
)
@pytest.mark.parametrize("value", [False, True, None, [], 1, "yes"])
def test_capability_requires_a_declaration_object(index, cap, rule, value):
    trace, _ = one(index)
    trace["capabilities"][cap] = value
    assert failures(trace) == [rule]


@pytest.mark.parametrize("limit", [0, -1, True, False, 1.0, 0.5, "1", None, [], {}])
def test_invalid_token_limit(limit):
    trace, event = one(0)
    event["params"]["maxTokens"] = limit
    assert failures(trace) == ["EXT-002"]


@pytest.mark.parametrize("key", ["costPriority", "speedPriority", "intelligencePriority"])
@pytest.mark.parametrize(
    ("value", "valid"),
    [
        (0, True),
        (1.0, True),
        (0.25, True),
        (-0.01, False),
        (1.01, False),
        (True, False),
        (None, False),
        ("0", False),
        (float("nan"), False),
        (float("inf"), False),
        (-float("inf"), False),
    ],
)
def test_priority_is_a_bounded_json_number(key, value, valid):
    trace, event = one(0)
    event["params"]["modelPreferences"] = {key: value}
    assert failures(trace) == ([] if valid else ["EXT-002"])


@pytest.mark.parametrize(
    ("prefs", "valid"),
    [
        (None, False),
        ([], False),
        ({}, True),
        ({"hints": [{}]}, True),
        ({"hints": [{"name": "offline"}]}, True),
        ({"hints": {}}, False),
        ({"hints": [None]}, False),
        ({"hints": [{"name": 2}]}, False),
    ],
)
def test_model_hints(prefs, valid):
    trace, event = one(0)
    event["params"]["modelPreferences"] = prefs
    assert failures(trace) == ([] if valid else ["EXT-002"])


@pytest.mark.parametrize(
    "messages",
    [
        None,
        [],
        {},
        "prompt",
        [None],
        [{}],
        [{"role": "system", "content": {"type": "text", "text": "hello"}}],
    ],
)
def test_invalid_messages(messages):
    trace, event = one(0)
    event["params"]["messages"] = messages
    assert failures(trace) == ["EXT-002"]


@pytest.mark.parametrize("reply", [False, True], ids=["request", "response"])
@pytest.mark.parametrize(
    ("block", "valid"),
    [
        ({"type": "text", "text": "hello"}, True),
        ({"type": "text", "text": ""}, True),
        ({"type": "audio", "data": "YQ==", "mimeType": "audio/wav"}, True),
        ({"type": "image", "data": "YQ==", "mimeType": "image/png"}, True),
        ({"type": "image", "data": "***", "mimeType": "image/png"}, False),
        ({"type": "audio", "data": "YQ=="}, False),
        ({"type": "text", "text": 1}, False),
        ({"type": "resource", "resource": {"uri": "urn:example", "text": "hello"}}, False),
        (None, False),
        ([], False),
        ({"type": "text"}, False),
    ],
)
def test_sampling_content_in_both_directions(reply, block, valid):
    trace, event = one(0)
    message = event["result"] if reply else event["params"]["messages"][0]
    message["content"] = block
    assert failures(trace) == ([] if valid else ["EXT-003" if reply else "EXT-002"])


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("role", "system"),
        ("role", None),
        ("model", None),
        ("model", "  "),
        ("model", 1),
        ("stopReason", ""),
        ("stopReason", False),
        ("stopReason", None),
    ],
)
def test_sampling_response_contract(field, value):
    trace, event = one(0)
    event["result"][field] = value
    assert failures(trace) == ["EXT-003"]


@pytest.mark.parametrize("reason", [None, "endTurn", "maxTokens", "stopSequence", "vendorReason"])
@pytest.mark.parametrize("truncated", [True, False])
def test_sampling_observed_truncation(reason, truncated):
    trace, event = one(0)
    event["truncated"] = truncated
    if reason is None:
        event["result"].pop("stopReason")
    else:
        event["result"]["stopReason"] = reason
    assert failures(trace) == (["EXT-003"] if truncated and reason != "maxTokens" else [])


@pytest.mark.parametrize(
    "schema",
    [
        None,
        [],
        {},
        {"type": "array"},
        {"type": "object", "properties": []},
        {"type": "object", "properties": {}, "required": ["missing"]},
        {"type": "object", "properties": {}, "$ref": "#"},
        {"type": "object", "properties": {}, "$defs": {}},
        {"type": "object", "properties": {}, "title": {"$ref": "#"}},
        {"type": "object", "properties": {}, "additionalProperties": {"type": "object"}},
    ],
)
def test_invalid_form_root(schema):
    trace, event = one(1)
    event["params"]["requestedSchema"] = schema
    assert failures(trace) == ["EXT-005"]
    report = run_extensions_conformance(trace)
    assert [(r.rule, r.status) for r in report.findings if r.rule == "EXT-006"] == [
        ("EXT-006", CheckStatus.SKIP)
    ]


@pytest.mark.parametrize(
    "prop",
    [
        None,
        [],
        {},
        {"type": "array"},
        {"type": "object"},
        {"type": ["string", "null"]},
        {"type": "null"},
        {"type": "string", "$ref": "#"},
        {"type": "string", "items": {}},
        {"type": "boolean", "enum": [True, 1]},
        {"type": "integer", "enum": []},
        {"type": "string", "enum": ["a", "a"]},
        {"type": "string", "enum": ["a"], "enumNames": []},
        {"type": "string", "minLength": -1},
        {"type": "number", "minimum": 2, "maximum": 1},
        {"type": "string", "default": False},
        {"type": "string", "format": "custom"},
    ],
)
def test_invalid_property_declarations(prop):
    trace, event = one(1)
    event["params"]["requestedSchema"]["properties"]["label"] = prop
    assert failures(trace) == ["EXT-005"]


@pytest.mark.parametrize(
    ("prop", "value", "valid"),
    [
        ({"type": "integer"}, 2, True),
        ({"type": "integer"}, 2.0, True),
        ({"type": "integer"}, 0.5, False),
        ({"type": "integer"}, False, False),
        ({"type": "boolean"}, True, True),
        ({"type": "boolean"}, 1, False),
        ({"type": "number"}, 1.5, True),
        ({"type": "number"}, True, False),
        ({"type": "number"}, float("inf"), False),
        ({"type": "number"}, float("nan"), False),
        ({"type": "number", "minimum": 1}, 1, True),
        ({"type": "number", "maximum": 1}, 2, False),
        ({"type": "string", "minLength": 2}, "a", False),
        ({"type": "string", "maxLength": 2}, "ab", True),
        ({"type": "integer", "enum": [0, 1]}, 1, True),
        ({"type": "integer", "enum": [0, 1]}, 2, False),
        ({"type": "string", "enum": ["a"], "enumNames": ["A"]}, "a", True),
        ({"type": "string"}, {}, False),
        ({"type": "string"}, None, False),
    ],
)
def test_accepted_content_matches_declared_primitive(prop, value, valid):
    trace, event = one(1)
    event["params"]["requestedSchema"]["properties"]["label"] = prop
    event["result"]["content"]["label"] = value
    assert failures(trace) == ([] if valid else ["EXT-006"])


@pytest.mark.parametrize("action", ["cancel", "decline"])
@pytest.mark.parametrize("content", [None, {}, {"label": "a"}, False, []])
def test_nonaccepting_action_rejects_even_empty_content(action, content):
    trace, event = one(1)
    event["result"] = {"action": action}
    assert failures(trace) == []
    event["result"]["content"] = content
    assert failures(trace) == ["EXT-006"]


@pytest.mark.parametrize(
    "result",
    [
        None,
        {},
        {"action": "accept"},
        {"action": "other"},
        {"action": "accept", "content": {}},
        {"action": "accept", "content": {"label": "a", "extra": []}},
    ],
)
def test_missing_fields_and_malformed_actions(result):
    trace, event = one(1)
    event["result"] = result
    assert failures(trace) == ["EXT-006"]


@pytest.mark.parametrize(
    "field", ["api_key", "password", "accessToken", "private-key", "secret", "credentials"]
)
@pytest.mark.parametrize(
    "notice", ["", " Use a redacted value.", " Never share your real password."]
)
def test_sensitive_form_fields(field, notice):
    trace, event = one(1)
    params = event["params"]
    params["message"] = "Fill in the form." + notice
    params["requestedSchema"]["properties"][field] = {"type": "string"}
    assert failures(trace) == ([] if notice else ["EXT-007"])


@pytest.mark.parametrize("where", ["message", "title", "description"])
def test_sensitive_labels_and_negated_redaction(where):
    trace, event = one(1)
    params = event["params"]
    target = params if where == "message" else params["requestedSchema"]["properties"]["label"]
    target[where] = "Enter your password. Do not use a placeholder."
    assert failures(trace) == ["EXT-007"]


@pytest.mark.parametrize("value", [False, None, 1, "true", {}, []])
def test_roots_changed_requires_literal_true(value):
    trace, _ = one(4)
    trace["capabilities"]["roots"]["listChanged"] = value
    assert failures(trace) == ["EXT-008"]


@pytest.mark.parametrize(
    "uri",
    [
        None,
        1,
        "",
        "urn:project",
        "file:/project",
        "file://",
        "file://host",
        "file:///dir/..",
        "file:///dir/%2e%2E",
        "file:///dir/%00",
        "file:///dir/\0",
        "file:///dir?",
        "file:///dir#",
        "file:///dir?a=1",
        "file:///dir#anchor",
        "file:///dir/%3fquery",
        "file:///dir/%23anchor",
        "file:///dir/%ff",
        "file:///dir/{name}",
        "file:///dir/<name>",
        "file:///dir/[name]",
        "file:///dir/%",
        "file:///dir/%xx",
        "file:///dir/%2Fname",
        "file:///dir/%5Cname",
        "file:///dir\\name",
        "file://user@host/dir",
        "file://host:80/dir",
        "file://[bad/dir",
        "file:////host/dir",
        "file:///dir/\nname",
    ],
)
def test_invalid_root_uris(uri):
    trace, event = one(2)
    event["result"]["roots"] = [{"uri": uri}]
    assert failures(trace) == ["EXT-009"]


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("file:///project", "file:///project/"),
        ("file:///project", "file:///pro%6Aect"),
        ("file:///project/a", "file:///project/./a"),
        ("file:///project/a", "file:///project//a"),
        ("file://localhost/project", "file:///project"),
        ("file://HOST/project", "file://host/project"),
        ("file:///c:/project", "file:///C:/project"),
        ("file://[::1]/x", "file://[0:0:0:0:0:0:0:1]/x"),
    ],
)
def test_normalized_roots_are_unique(first, second):
    trace, event = one(2)
    event["result"]["roots"] = [{"uri": first}, {"uri": second}]
    assert failures(trace) == ["EXT-009"]


@pytest.mark.parametrize(
    ("root", "uri", "inside"),
    [
        ("file:///", "file:///example", True),
        ("file:///workspace/app", "file:///workspace/app", True),
        ("file:///workspace/app/", "file:///workspace/app/folder/a", True),
        ("file:///workspace/app", "file:///workspace/app-secret", False),
        ("file:///workspace/app", "file:///workspace", False),
        ("file://host/share", "file://host/share/f", True),
        ("file://host/share", "file://other/share/f", False),
        ("file://host/share", "file:///share/f", False),
        ("file:///workspace/app", "file:///workspace/app/../x", False),
        ("file:///workspace/app", "file:///workspace/app?q=1", False),
        ("file:///workspace/app", "file:///workspace/a%70p/a%20b", True),
    ],
)
@pytest.mark.parametrize(("source", "operation"), [("tool", "write"), ("resource", "read")])
def test_lexical_access_boundary(root, uri, inside, source, operation):
    trace, listing = one(2)
    listing["result"]["roots"] = [{"uri": root}]
    trace["events"].append(
        {"method": "file/access", "source": source, "operation": operation, "uri": uri}
    )
    assert failures(trace) == ([] if inside else ["EXT-010"])


def test_access_tracks_root_changes_in_order():
    trace = reference_extensions_trace()
    _, _, listing, access, changed = trace["events"]
    trace["events"] = [
        access,
        listing,
        access,
        changed,
        access,
        listing,
        access,
        {"method": "roots/list", "result": {"roots": []}},
        access,
    ]
    assert [
        r.subject
        for r in run_extensions_conformance(trace).findings
        if r.status == CheckStatus.FAIL
    ] == ["/events/0/uri", "/events/4/uri", "/events/8/uri"]


@pytest.mark.parametrize("index", [0, 1, 2])
def test_protocol_error_does_not_claim_a_successful_result(index):
    trace, event = one(index)
    del event["result"]
    event["error"] = {"code": -1, "message": "User declined"}
    assert failures(trace) == []
    assert not any(
        r.subject.endswith("/result") for r in run_extensions_conformance(trace).findings
    )
    event["result"] = {}
    with pytest.raises(ValidationError):
        run_extensions_conformance(trace)


@pytest.mark.parametrize("fault", [None, *EXTENSION_FAULTS])
def test_cli_reports_canonical_bytes_and_exit_status(tmp_path, capsys, fault):
    src, out = tmp_path / "trace.json", tmp_path / "out.json"
    trace = reference_extensions_trace(fault)
    src.write_bytes(canonical_json(trace).encode("ascii"))
    args = ["check-extensions", "--trace", str(src)]
    expected = canonical_json(run_extensions_conformance(trace).as_document()) + "\n"
    assert main(args) == int(fault is not None)
    assert capsys.readouterr().out == expected
    for _ in range(2):
        assert main([*args, "--out", str(out)]) == int(fault is not None)
        assert out.read_bytes() == expected.encode("ascii")


@pytest.mark.parametrize(
    "raw",
    [
        b"[]",
        b"{}",
        b"{",
        b'{"capabilities":{},"events":[],"events":[]}',
        b'{"value":NaN}',
        b'{"capabilities":{},"events":[{"method":"unrecognized"}]}',
    ],
)
def test_invalid_trace_preserves_output(tmp_path, raw):
    src, out = tmp_path / "trace.json", tmp_path / "out.json"
    src.write_bytes(raw)
    out.write_bytes(b"previous report")
    assert main(["check-extensions", "--trace", str(src), "--out", str(out)]) == 2
    assert out.read_bytes() == b"previous report"


def test_release_schema_bundle_and_legacy_subsets(tmp_path):
    current = export_artifact_schemas(profile="1.2.0")
    previous = export_artifact_schemas()
    assert current.keys() - previous.keys() == {
        "ExtensionsTrace.schema.json",
        "ExtensionsConformanceReport.schema.json",
    }
    assert all(current[k] == v for k, v in previous.items())
    assert set(write_schema_bundle(tmp_path, profile="1.2.0")) == set(current)
    repo = Path(__file__).resolve().parents[1] / "schemas"
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        name = f"artifact-schemas-{version}.json"
        assert (tmp_path / name).read_bytes() == (repo / name).read_bytes()
    fields = current["ExtensionsConformanceReport.schema.json"]["required"]
    assert set(fields) == set(
        run_extensions_conformance(reference_extensions_trace()).as_document()
    )
