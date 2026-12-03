import pytest

from mcp_conformance_kit._schema import (
    Unsupported,
    inspect_schema,
    invalid_arguments,
    matches,
    witness,
)
from mcp_conformance_kit.schema_checks import valid_content


@pytest.mark.parametrize(
    ("value", "allowed"),
    [
        (None, {"null"}),
        (False, {"boolean"}),
        (True, {"boolean"}),
        (0, {"integer", "number"}),
        (-2, {"integer", "number"}),
        (7.0, {"integer", "number"}),
        (0.1, {"number"}),
        ("", {"string"}),
        ("5", {"string"}),
        ([], {"array"}),
        ({}, {"object"}),
    ],
)
@pytest.mark.parametrize(
    "kind", ["null", "boolean", "integer", "number", "string", "array", "object"]
)
def test_json_type_domain(value, allowed, kind):
    assert matches({"type": kind}, value, {}) == (kind in allowed)


@pytest.mark.parametrize(
    ("key", "tests"),
    [
        ("minimum", [(1, False), (2, True), (3, True)]),
        ("exclusiveMinimum", [(1, False), (2, False), (3, True)]),
        ("maximum", [(1, True), (2, True), (3, False)]),
        ("exclusiveMaximum", [(1, True), (2, False), (3, False)]),
        ("multipleOf", [(1, False), (2, True), (4, True)]),
        ("minLength", [("a", False), ("汉字", True), ("abc", True)]),
        ("maxLength", [("a", True), ("汉字", True), ("abc", False)]),
        ("minItems", [([0], False), ([0, 1], True), ([0, 1, 2], True)]),
        ("maxItems", [([0], True), ([0, 1], True), ([0, 1, 2], False)]),
        ("minProperties", [({}, False), ({"a": 0, "b": 0}, True), ({"a": 0}, False)]),
        (
            "maxProperties",
            [({}, True), ({"a": 0, "b": 0}, True), ({"a": 0, "b": 0, "c": 0}, False)],
        ),
    ],
)
def test_assertion_boundaries(key, tests):
    assert [matches({key: 2}, v, {}) for v, _ in tests] == [ok for _, ok in tests]


@pytest.mark.parametrize(
    "key", ["minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"]
)
@pytest.mark.parametrize("bad", [None, -1, True, "2", 1.2])
def test_invalid_cardinalities(key, bad):
    with pytest.raises(ValueError):
        inspect_schema({"type": "object", "properties": {"v": {key: bad}}})


@pytest.mark.parametrize(
    "key", ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"]
)
@pytest.mark.parametrize("bad", [True, None, [], "1"])
def test_invalid_numeric_constraints(key, bad):
    with pytest.raises(ValueError):
        inspect_schema({"type": "object", "properties": {"v": {key: bad}}})


@pytest.mark.parametrize(
    "inner",
    [
        {"minLength": 3, "maxLength": 2},
        {"minItems": 3, "maxItems": 2},
        {"minimum": 1, "exclusiveMaximum": 1},
        {"exclusiveMinimum": 1, "maximum": 1},
        {"multipleOf": 0},
        {"multipleOf": -1},
        {"type": ["integer", "integer"]},
        {"type": []},
        {"type": "bytes"},
        {"type": 42},
        {"enum": []},
        {"enum": ["x", "x"]},
        {"enum": [[1], [1.0]]},
        {"enum": {}},
        {"properties": []},
        {"$defs": 5},
        {"required": ["a"]},
        {"required": "a"},
        {"required": ["a", "a"], "properties": {"a": {}}},
        {"items": 5},
        {"uniqueItems": 1},
        {"additionalProperties": 0},
        {"$ref": "#/$defs/missing"},
        {"$ref": "#"},
        {"$defs": {"b": {"$ref": "#/$defs/a"}}, "$ref": "#/$defs/b"},
    ],
)
def test_invalid_schema(inner):
    with pytest.raises(ValueError):
        inspect_schema({"type": "object", "properties": {"v": inner}})


@pytest.mark.parametrize(
    ("prop", "predicate"),
    [
        ({"type": "integer", "minimum": 3.1}, lambda x: type(x) is int and x >= 4),
        ({"type": "integer", "exclusiveMaximum": -2}, lambda x: type(x) is int and x <= -3),
        ({"type": "integer", "minimum": 2, "multipleOf": 1.5}, lambda x: x == 3),
        (
            {"type": "number", "exclusiveMinimum": 0.05, "exclusiveMaximum": 0.06},
            lambda x: 0.05 < x < 0.06,
        ),
        (
            {"type": "number", "minimum": -0.3, "maximum": -0.3, "multipleOf": 0.1},
            lambda x: x == -0.3,
        ),
        ({"type": "string", "minLength": 3}, lambda x: len(x) >= 3),
        ({"type": "string", "maxLength": 0}, lambda x: x == ""),
        ({"type": "boolean"}, lambda x: type(x) is bool),
        ({"type": "null"}, lambda x: x is None),
        ({"enum": [True, 1]}, lambda x: x is True),
        ({"const": {"k": None}}, lambda x: x == {"k": None}),
        ({"type": "array", "minItems": 2, "items": {"const": "a"}}, lambda x: x == ["a", "a"]),
        ({"$ref": "#/$defs/a~1b~0c"}, lambda x: x == "resolved"),
    ],
)
def test_constructed_witness_and_probes(prop, predicate):
    root = {
        "type": "object",
        "properties": {"v": prop},
        "required": ["v"],
        "$defs": {"a/b~c": {"const": "resolved"}},
    }
    inspect_schema(root)
    instance = witness(root, root)
    assert predicate(instance["v"])
    probes = invalid_arguments(root, instance)
    assert ("missing/v", {}) in probes
    assert all(not matches(root, args, root) for _, args in probes)


@pytest.mark.parametrize(
    ("prop", "value", "expected"),
    [
        ({"enum": [1]}, True, False),
        ({"enum": [1]}, 1.0, True),
        ({"const": {"v": 0}}, {"v": False}, False),
        ({"type": ["string", "null"]}, None, True),
        ({"type": ["string", "null"]}, False, False),
        ({"uniqueItems": True}, [1, True], True),
        ({"uniqueItems": True}, [1, 1.0], False),
        ({"items": {"type": "boolean"}}, [True, 0], False),
        ({"additionalProperties": False}, {"x": 1}, False),
        ({"additionalProperties": {"type": "null"}}, {"x": None}, True),
        (False, 0, False),
        (True, 0, True),
    ],
)
def test_nested_json_semantics(prop, value, expected):
    assert matches(prop, value, {}) == expected


@pytest.mark.parametrize(
    "prop",
    [
        {"type": "string", "minLength": 5000},
        {"type": "array", "minItems": 100},
        {"type": "integer", "minimum": 0.1, "maximum": 0.2},
        False,
    ],
)
def test_bounded_inconclusive_witness(prop):
    with pytest.raises(Unsupported):
        witness(prop, {})


@pytest.mark.parametrize(
    ("block", "valid"),
    [
        ({"type": "text", "text": ""}, True),
        ({"type": "text", "text": 1}, False),
        ({"type": "text"}, False),
        ({"type": "image", "mimeType": "image/png", "data": "YQ=="}, True),
        ({"type": "audio", "mimeType": "audio/wav", "data": "Yg=="}, True),
        ({"type": "audio", "data": "AA=="}, False),
        ({"type": "image", "data": "AA==", "mimeType": ""}, False),
        ({"type": "image", "data": "?", "mimeType": "image/png"}, False),
        ({"type": "audio", "data": "字", "mimeType": "audio/wav"}, False),
        ({"type": "resource", "resource": {"uri": "demo:///a", "blob": "eA=="}}, True),
        ({"type": "resource", "resource": {"uri": "demo:///a", "text": ""}}, True),
        ({"type": "resource", "resource": {"uri": "demo:///a", "text": "", "blob": ""}}, False),
        ({"type": "resource", "resource": {"text": ""}}, False),
        ({"type": "resource"}, False),
        ({"type": "future"}, False),
        ({}, False),
        (None, False),
        ([], False),
    ],
)
def test_content_blocks(block, valid):
    assert valid_content(block) == valid
