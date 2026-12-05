"""Bounded, stdlib-only JSON Schema (2020-12 subset) validator for MCP tool inputs and outputs.

Fail-closed by design: ``check_schema`` rejects at registration time any keyword this validator does not
enforce (so a schema never *looks* enforced while being ignored), any non-local ``$ref`` (never fetched),
and schemas exceeding depth / composition bounds.
"""

from __future__ import annotations

import math
import re
from typing import Any

ANNOTATION_KEYWORDS = frozenset({
    "$schema", "$id", "$comment", "$anchor", "title", "description", "default", "examples",
    "deprecated", "readOnly", "writeOnly", "format", "contentMediaType", "contentEncoding",
})
VALIDATION_KEYWORDS = frozenset({
    "type", "enum", "const", "properties", "required", "additionalProperties", "patternProperties",
    "minProperties", "maxProperties", "propertyNames", "items", "prefixItems", "minItems", "maxItems",
    "uniqueItems", "minLength", "maxLength", "pattern", "minimum", "maximum", "exclusiveMinimum",
    "exclusiveMaximum", "multipleOf", "anyOf", "oneOf", "allOf", "not", "$ref", "$defs", "definitions",
})
MAX_SCHEMA_DEPTH = 32
MAX_COMPOSITION = 16
MAX_ERRORS = 8
MAX_PATTERN_LEN = 512
_TYPES = frozenset({"string", "number", "integer", "boolean", "object", "array", "null"})


class SchemaError(ValueError):
    """The schema itself is invalid or uses an unsupported feature."""


def check_schema(schema: Any, *, where: str = "schema", unknown_keywords: str = "error") -> None:
    """Validate a schema definition (raise ``SchemaError``). Call once at tool registration."""
    if unknown_keywords not in ("error", "ignore"):
        raise ValueError("unknown_keywords must be 'error' or 'ignore'")
    _check(schema, schema, where, 0, unknown_keywords=unknown_keywords)


def _check(node: Any, root: Any, where: str, depth: int, *, unknown_keywords: str = "error") -> None:
    if depth > MAX_SCHEMA_DEPTH:
        raise SchemaError(f"{where}: schema too deep (> {MAX_SCHEMA_DEPTH})")
    if isinstance(node, bool):
        return
    if not isinstance(node, dict):
        raise SchemaError(f"{where}: a schema must be an object or a boolean")
    unknown = set(node) - ANNOTATION_KEYWORDS - VALIDATION_KEYWORDS
    if unknown and unknown_keywords != "ignore":
        raise SchemaError(f"{where}: unsupported keywords {sorted(unknown)} (not enforced by dw-mcp-guard)")
    t = node.get("type")
    if t is not None:
        types = [t] if isinstance(t, str) else t
        if not isinstance(types, list) or not types or any(x not in _TYPES for x in types):
            raise SchemaError(f"{where}.type: invalid type {t!r}")
    if "pattern" in node:
        pat = node["pattern"]
        if not isinstance(pat, str) or len(pat) > MAX_PATTERN_LEN:
            raise SchemaError(f"{where}.pattern: invalid or too long")
        try:
            re.compile(pat)
        except re.error as exc:
            raise SchemaError(f"{where}.pattern: {exc}") from None
    for kw in ("required",):
        if kw in node and (not isinstance(node[kw], list) or not all(isinstance(x, str) for x in node[kw])):
            raise SchemaError(f"{where}.{kw}: list of strings expected")
    if "enum" in node and not isinstance(node["enum"], list):
        raise SchemaError(f"{where}.enum: list expected")
    if "$ref" in node:
        _resolve_ref(root, node["$ref"], where)
    for kw in ("properties", "patternProperties", "$defs", "definitions"):
        sub = node.get(kw)
        if sub is None:
            continue
        if not isinstance(sub, dict):
            raise SchemaError(f"{where}.{kw}: object expected")
        for k, v in sub.items():
            if kw == "patternProperties":
                try:
                    re.compile(k)
                except re.error as exc:
                    raise SchemaError(f"{where}.patternProperties: {exc}") from None
            _check(v, root, f"{where}.{kw}.{k}", depth + 1, unknown_keywords=unknown_keywords)
    for kw in ("additionalProperties", "items", "not", "propertyNames"):
        if kw in node:
            _check(node[kw], root, f"{where}.{kw}", depth + 1, unknown_keywords=unknown_keywords)
    for kw in ("prefixItems", "anyOf", "oneOf", "allOf"):
        if kw in node:
            seq = node[kw]
            if not isinstance(seq, list) or not seq or len(seq) > MAX_COMPOSITION:
                raise SchemaError(f"{where}.{kw}: 1..{MAX_COMPOSITION} schemas expected")
            for i, v in enumerate(seq):
                _check(v, root, f"{where}.{kw}[{i}]", depth + 1, unknown_keywords=unknown_keywords)


def _resolve_ref(root: Any, ref: Any, where: str) -> Any:
    if not isinstance(ref, str) or not ref.startswith("#"):
        raise SchemaError(f"{where}.$ref: only local references ('#/...') are allowed, never fetched")
    node = root
    if ref in ("#", "#/"):
        return root
    for part in ref[2:].split("/") if ref.startswith("#/") else [None]:
        if part is None:
            raise SchemaError(f"{where}.$ref: unsupported reference {ref!r}")
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise SchemaError(f"{where}.$ref: unresolved reference {ref!r}")
        node = node[part]
    return node


def validate(instance: Any, schema: Any) -> list[str]:
    """Return up to ``MAX_ERRORS`` human-readable violations (empty list = valid).

    Fail-closed: a value the validator cannot evaluate (too large, too deeply nested) is a violation,
    never an exception that would take the transport down."""
    errors: list[str] = []
    try:
        _validate(instance, schema, schema, "$", errors, 0)
    except (OverflowError, RecursionError, ValueError, TypeError, ZeroDivisionError):
        return ["$: value cannot be validated (too large or too deeply nested)"]
    return errors[:MAX_ERRORS]


def _type_ok(value: Any, t: str) -> bool:
    if t == "null":
        return value is None
    if t == "boolean":
        return isinstance(value, bool)
    if t == "integer":
        return (isinstance(value, int) and not isinstance(value, bool)) or (
            isinstance(value, float) and math.isfinite(value) and value.is_integer())
    if t == "number":
        # NaN / ±Infinity are not JSON numbers (and NaN slips past every minimum/maximum comparison).
        return isinstance(value, int) and not isinstance(value, bool) or (
            isinstance(value, float) and math.isfinite(value))
    if t == "string":
        return isinstance(value, str)
    if t == "array":
        return isinstance(value, list)
    if t == "object":
        return isinstance(value, dict)
    return False


def _canon(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return (type(value).__name__, value)
    if isinstance(value, (int, float)):
        return ("num", float(value))
    if isinstance(value, list):
        return ("arr", tuple(_canon(v) for v in value))
    if isinstance(value, dict):
        return ("obj", tuple(sorted((k, _canon(v)) for k, v in value.items())))
    return ("other", repr(value))


def _validate(value: Any, node: Any, root: Any, path: str, errors: list[str], depth: int) -> None:
    if len(errors) >= MAX_ERRORS:
        return
    if depth > MAX_SCHEMA_DEPTH * 2:
        errors.append(f"{path}: maximum validation depth exceeded")
        return
    if node is True:
        return
    if node is False:
        errors.append(f"{path}: no value allowed here")
        return
    if not isinstance(node, dict):
        return
    if "$ref" in node:
        _validate(value, _resolve_ref(root, node["$ref"], path), root, path, errors, depth + 1)
    t = node.get("type")
    if t is not None:
        types = [t] if isinstance(t, str) else t
        if not any(_type_ok(value, x) for x in types):
            errors.append(f"{path}: expected {'/'.join(types)}, got {_json_type(value)}")
            return
    if "const" in node and _canon(value) != _canon(node["const"]):
        errors.append(f"{path}: must equal {node['const']!r}")
    if "enum" in node and _canon(value) not in {_canon(v) for v in node["enum"]}:
        allowed = ", ".join(repr(v) for v in node["enum"][:10])
        errors.append(f"{path}: must be one of {allowed}")
    if isinstance(value, str):
        if "minLength" in node and len(value) < node["minLength"]:
            errors.append(f"{path}: shorter than {node['minLength']} characters")
        if "maxLength" in node and len(value) > node["maxLength"]:
            errors.append(f"{path}: longer than {node['maxLength']} characters")
        if "pattern" in node and not re.search(node["pattern"], value):
            errors.append(f"{path}: does not match the expected pattern")
    if _type_ok(value, "number"):
        if "minimum" in node and value < node["minimum"]:
            errors.append(f"{path}: must be >= {node['minimum']}")
        if "maximum" in node and value > node["maximum"]:
            errors.append(f"{path}: must be <= {node['maximum']}")
        if "exclusiveMinimum" in node and value <= node["exclusiveMinimum"]:
            errors.append(f"{path}: must be > {node['exclusiveMinimum']}")
        if "exclusiveMaximum" in node and value >= node["exclusiveMaximum"]:
            errors.append(f"{path}: must be < {node['exclusiveMaximum']}")
        if "multipleOf" in node and node["multipleOf"] and not _is_multiple(value, node["multipleOf"]):
            errors.append(f"{path}: must be a multiple of {node['multipleOf']}")
    if isinstance(value, dict):
        props = node.get("properties") or {}
        for req in node.get("required") or []:
            if req not in value:
                errors.append(f"{path}: missing required property '{req}'")
        if "minProperties" in node and len(value) < node["minProperties"]:
            errors.append(f"{path}: fewer than {node['minProperties']} properties")
        if "maxProperties" in node and len(value) > node["maxProperties"]:
            errors.append(f"{path}: more than {node['maxProperties']} properties")
        pattern_props = node.get("patternProperties") or {}
        for key, sub in value.items():
            matched = False
            if key in props:
                matched = True
                _validate(sub, props[key], root, f"{path}.{key}", errors, depth + 1)
            for pat, psch in pattern_props.items():
                if re.search(pat, key):
                    matched = True
                    _validate(sub, psch, root, f"{path}.{key}", errors, depth + 1)
            if "propertyNames" in node:
                _validate(key, node["propertyNames"], root, f"{path}.<{key}>", errors, depth + 1)
            if not matched and "additionalProperties" in node:
                ap = node["additionalProperties"]
                if ap is False:
                    errors.append(f"{path}: unexpected property '{key[:64]}'")
                else:
                    _validate(sub, ap, root, f"{path}.{key}", errors, depth + 1)
    if isinstance(value, list):
        if "minItems" in node and len(value) < node["minItems"]:
            errors.append(f"{path}: fewer than {node['minItems']} items")
        if "maxItems" in node and len(value) > node["maxItems"]:
            errors.append(f"{path}: more than {node['maxItems']} items")
        if node.get("uniqueItems") and len({_canon(v) for v in value}) != len(value):
            errors.append(f"{path}: items must be unique")
        prefix = node.get("prefixItems") or []
        for i, item in enumerate(value):
            if i < len(prefix):
                _validate(item, prefix[i], root, f"{path}[{i}]", errors, depth + 1)
            elif "items" in node:
                _validate(item, node["items"], root, f"{path}[{i}]", errors, depth + 1)
    for kw in ("allOf",):
        for sub in node.get(kw) or []:
            _validate(value, sub, root, path, errors, depth + 1)
    if "anyOf" in node:
        if not any(not _sub_errors(value, s, root, path, depth) for s in node["anyOf"]):
            errors.append(f"{path}: does not match any allowed form (anyOf)")
    if "oneOf" in node:
        n = sum(1 for s in node["oneOf"] if not _sub_errors(value, s, root, path, depth))
        if n != 1:
            errors.append(f"{path}: must match exactly one form (oneOf), matched {n}")
    if "not" in node and not _sub_errors(value, node["not"], root, path, depth):
        errors.append(f"{path}: matches a forbidden form (not)")


def _is_multiple(value: Any, step: Any) -> bool:
    """Exact for integers (no float division: huge ints would overflow), tolerant for floats."""
    if isinstance(value, int) and isinstance(step, int) and not isinstance(step, bool):
        return value % step == 0
    q = float(value) / float(step)  # OverflowError is turned into a violation by validate()
    return math.isfinite(q) and abs(q - round(q)) <= 1e-9 * max(1.0, abs(q))


def _sub_errors(value: Any, node: Any, root: Any, path: str, depth: int) -> list[str]:
    errs: list[str] = []
    _validate(value, node, root, path, errs, depth + 1)
    return errs


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, float) and not math.isfinite(value):
        return "NaN/Infinity (not a JSON number)"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__
