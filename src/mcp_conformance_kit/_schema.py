"""A finite JSON Schema assertion profile and bounded deterministic witness search."""

from __future__ import annotations

import math
from fractions import Fraction
from typing import Any

from ._core import canonical_json
from .transport import Frame

TYPES = {"null", "object", "array", "boolean", "string", "integer", "number"}
ANNOTATIONS = {
    "title",
    "description",
    "default",
    "examples",
    "$comment",
    "$schema",
    "deprecated",
    "readOnly",
    "writeOnly",
}
KEYWORDS = {
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "$ref",
    "$defs",
    "items",
    "uniqueItems",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "minProperties",
    "maxProperties",
}


class SchemaError(ValueError):
    """Invalid JSON Schema declaration."""


class Unsupported(ValueError):
    """The schema needs assertions or a witness outside this release's profile."""


def _ref(root: Frame, pointer: Any) -> Any:
    if not isinstance(pointer, str) or not (pointer == "#" or pointer.startswith("#/")):
        raise Unsupported("Only local JSON Pointer references are supported")
    target: Any = root
    for token in pointer.split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(target, dict) or token not in target:
            raise ValueError("Unresolved local reference")
        target = target[token]
    return target


def _numeric(value: Any) -> bool:
    return type(value) in (int, float)


def _equal(left: Any, right: Any) -> bool:
    if _numeric(left) and _numeric(right):
        return bool(left == right)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_equal(x, y) for x, y in zip(left, right))
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_equal(left[k], right[k]) for k in left)
    return type(left) is type(right) and bool(left == right)


def inspect_schema(root: Any) -> None:
    if not isinstance(root, dict) or root.get("type") != "object":
        raise ValueError("Root schema must declare object type")
    seen: set[int] = set()
    active: set[int] = set()

    def visit(node: Any) -> None:
        if isinstance(node, bool):
            return
        if not isinstance(node, dict):
            raise SchemaError("Expected a schema object or boolean")
        if id(node) in active:
            raise ValueError("Cyclic local schema reference")
        if id(node) in seen:
            return
        active.add(id(node))
        kind = node.get("type")
        if "type" in node:
            types = kind if isinstance(kind, list) else [kind]
            if (
                not types
                or any(not isinstance(t, str) or t not in TYPES for t in types)
                or len(set(types)) != len(types)
            ):
                raise ValueError("Invalid schema type")
        for key in ("properties", "$defs"):
            children = node.get(key, {})
            if not isinstance(children, dict):
                raise SchemaError(f"{key} must be an object")
            for child in children.values():
                visit(child)
        required = node.get("required", [])
        if (
            not isinstance(required, list)
            or any(not isinstance(k, str) or k not in node.get("properties", {}) for k in required)
            or len(set(required)) != len(required)
        ):
            raise ValueError("Required keys must be unique, declared properties")
        if "$ref" in node:
            visit(_ref(root, node["$ref"]))
        for key in ("items", "additionalProperties"):
            if key in node:
                visit(node[key])
        for unit in ("Length", "Items", "Properties"):
            low, high = node.get("min" + unit, 0), node.get("max" + unit)
            if (
                type(low) is not int
                or low < 0
                or ("max" + unit in node and (type(high) is not int or high < low))
            ):
                raise ValueError(f"Invalid {unit.lower()} bounds")
        for key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"):
            if key in node and not _numeric(node[key]):
                raise ValueError(f"{key} must be numeric")
        if node.get("multipleOf", 1) <= 0:
            raise ValueError("multipleOf must be positive")
        for lower in ("minimum", "exclusiveMinimum"):
            for upper in ("maximum", "exclusiveMaximum"):
                if (
                    lower in node
                    and upper in node
                    and (
                        node[lower] > node[upper]
                        or (
                            node[lower] == node[upper]
                            and (lower != "minimum" or upper != "maximum")
                        )
                    )
                ):
                    raise ValueError("Empty numeric interval")
        if "uniqueItems" in node and not isinstance(node["uniqueItems"], bool):
            raise ValueError("uniqueItems must be boolean")
        if "enum" in node:
            values = node["enum"]
            if (
                not isinstance(values, list)
                or not values
                or any(any(_equal(v, w) for w in values[:i]) for i, v in enumerate(values))
            ):
                raise ValueError("Expected nonempty enum with distinct values")
        unknown = node.keys() - (ANNOTATIONS | KEYWORDS)
        if unknown:
            raise Unsupported("Unsupported schema keyword " + min(unknown))
        active.remove(id(node))
        seen.add(id(node))

    visit(root)


def _kind(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, int) or (isinstance(value, float) and value.is_integer()):
        return "integer"
    return "number"


def matches(node: Any, value: Any, root: Frame) -> bool:
    """Validate an instance against an already inspected schema."""
    if isinstance(node, bool):
        return node
    if "$ref" in node and not matches(_ref(root, node["$ref"]), value, root):
        return False
    types = node.get("type", list(TYPES))
    types = [types] if isinstance(types, str) else types
    kind = _kind(value)
    if kind not in types and not (kind == "integer" and "number" in types):
        return False
    if "const" in node and not _equal(node["const"], value):
        return False
    if "enum" in node and not any(_equal(v, value) for v in node["enum"]):
        return False
    if isinstance(value, dict):
        if not all(k in value for k in node.get("required", [])):
            return False
        props = node.get("properties", {})
        if not all(
            matches(props.get(k, node.get("additionalProperties", True)), v, root)
            for k, v in value.items()
        ):
            return False
        unit = "Properties"
    elif isinstance(value, list):
        if not all(matches(node.get("items", True), v, root) for v in value):
            return False
        if node.get("uniqueItems") and any(
            any(_equal(v, w) for w in value[:i]) for i, v in enumerate(value)
        ):
            return False
        unit = "Items"
    elif isinstance(value, str):
        unit = "Length"
    elif _numeric(value):
        return (
            node.get("minimum", -math.inf) <= value <= node.get("maximum", math.inf)
            and node.get("exclusiveMinimum", -math.inf)
            < value
            < node.get("exclusiveMaximum", math.inf)
            and (
                "multipleOf" not in node
                or (Fraction(str(value)) / Fraction(str(node["multipleOf"]))).denominator == 1
            )
        )
    else:
        return True
    return bool(node.get("min" + unit, 0) <= len(value) <= node.get("max" + unit, math.inf))


def witness(node: Any, root: Frame, budget: list[int] | None = None) -> Any:
    """Return a validated instance, or report that bounded construction was inconclusive."""
    if budget is None:
        budget = [1024]
    budget[0] -= 1
    if budget[0] < 0:
        raise Unsupported("Witness exceeds construction budget")
    if node is True:
        return None
    if node is False:
        raise Unsupported("Boolean false schema has no instance")
    for value in [
        *node.get("enum", []),
        *([node["const"]] if "const" in node else []),
        *([node["default"]] if "default" in node else []),
    ]:
        if matches(node, value, root):
            return value
    if "$ref" in node:
        value = witness(_ref(root, node["$ref"]), root, budget)
        if matches(node, value, root):
            return value
    types = node.get("type", ["null", "object", "string", "integer", "array", "boolean"])
    for kind in [types] if isinstance(types, str) else types:
        if kind == "object":
            props = node.get("properties", {})
            obj: Frame = {}
            for k in sorted(props, key=lambda k: (k not in node.get("required", []), k)):
                if len(obj) >= node.get("maxProperties", math.inf):
                    break
                try:
                    obj[k] = witness(props[k], root, budget)
                except Unsupported:
                    if k in node.get("required", []):
                        raise
            value = obj
        elif kind in ("integer", "number"):
            step = Fraction(str(node.get("multipleOf", 1)))
            if kind == "integer":
                step = Fraction(step.numerator)
            elif "multipleOf" not in node:
                bounds = [
                    Fraction(str(node[k]))
                    for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum")
                    if k in node
                ]
                step = Fraction(1, 2 * math.lcm(*(b.denominator for b in bounds)))
            index = 0
            if "maximum" in node:
                index = min(index, math.floor(Fraction(str(node["maximum"])) / step))
            if "exclusiveMaximum" in node:
                index = min(index, math.ceil(Fraction(str(node["exclusiveMaximum"])) / step) - 1)
            if "minimum" in node:
                index = max(index, math.ceil(Fraction(str(node["minimum"])) / step))
            if "exclusiveMinimum" in node:
                index = max(index, math.floor(Fraction(str(node["exclusiveMinimum"])) / step) + 1)
            number = index * step
            value = int(number) if number.denominator == 1 else float(number)
        elif kind == "string":
            length = node.get("minLength", 0)
            if length > 4096:
                raise Unsupported("String witness exceeds construction budget")
            value = "x" * min(max(1, length), node.get("maxLength", 4096))
        elif kind == "array":
            count = node.get("minItems", 0)
            if count > 64:
                raise Unsupported("Array witness exceeds construction budget")
            value = [witness(node.get("items", True), root, budget) for _ in range(count)]
        else:
            value = False if kind == "boolean" else None
        if matches(node, value, root):
            return value
    raise Unsupported("No validated witness within the construction budget")


def invalid_arguments(schema: Frame, valid: Frame) -> list[tuple[str, Frame]]:
    cases: list[tuple[str, Frame]] = []
    for key in sorted(schema.get("required", [])):
        cases.append((f"missing/{key}", {k: v for k, v in valid.items() if k != key}))
    for key, prop in sorted(schema.get("properties", {}).items()):
        if not isinstance(prop, dict):
            continue
        target = _ref(schema, prop["$ref"]) if "$ref" in prop else prop
        if not isinstance(target, dict):
            continue
        candidates: list[tuple[str, Any]] = [("type", v) for v in [True, 1, "x", None, [], {}]]
        if "enum" in target:
            original = target["enum"][0]
            if isinstance(original, str):
                other: Any = "__mck_outside_enum__"
                while other in target["enum"]:
                    other += "_"
            elif _numeric(original):
                other = max((v for v in target["enum"] if _numeric(v)), default=0) + 1
            else:
                other = not original if isinstance(original, bool) else "outside"
            candidates.append(("enum", other))
        for limit, delta in (
            ("minimum", -1),
            ("maximum", 1),
            ("exclusiveMinimum", 0),
            ("exclusiveMaximum", 0),
        ):
            if limit in target:
                candidates.append((limit, target[limit] + delta))
        for key_limit, factory in (("minLength", ""), ("minItems", [])):
            if target.get(key_limit, 0) > 0:
                candidates.append((key_limit, factory))
        for limit, unit in (("maxLength", "x"), ("maxItems", [None])):
            if limit in target and target[limit] < 4096:
                candidates.append((limit, unit * (target[limit] + 1)))
        used: set[str] = set()
        for label, bad in candidates:
            args = {**valid, key: bad}
            if label in used or matches(schema, args, schema):
                continue
            used.add(label)
            cases.append((f"{label}/{key}", args))
    if schema.get("additionalProperties") is False:
        extra = "__mck_extra__"
        while extra in schema.get("properties", {}):
            extra += "_"
        cases.append(("extra", {**valid, extra: None}))
    # Repeated labels can describe the same invalid instance. Send it only once.
    unique: dict[str, tuple[str, Frame]] = {}
    for label, args in cases:
        unique.setdefault(canonical_json(args), (label, args))
    return list(unique.values())
