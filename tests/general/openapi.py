"""Closed, semantic comparisons for both directions of the G7 echo contract."""

from __future__ import annotations

import hashlib
import re
from importlib.metadata import version

from wire.response import Mismatch, require

from .cases import Vector
from .expect import ERRORS, HERE, LIMITS, MODELS, MODES, canonical, decoded

LOCK = HERE.parent / "contract" / "requirements.lock"
ANNOTATIONS = {"title", "summary", "description", "example", "examples", "deprecated"}
PROFILE_ERRORS = {**ERRORS, "404": ["route_not_found"], "405": ["method_not_allowed"]}


def _local(node) -> None:
    """Reject external lookups before calling any standard validator."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref":
                require(isinstance(value, str) and
                        bool(re.fullmatch(r"#/components/(?:schemas|responses|requestBodies)/[a-zA-Z0-9._-]+", value)),
                        f"not a local component reference: {value!r}")
            elif key.startswith("$") or key in {"externalValue", "operationRef", "jsonSchemaDialect"}:
                raise Mismatch(f"reference or dialect override {key}")
            _local(value)
    elif isinstance(node, list):
        for value in node:
            _local(value)


def _closed(node: dict, allowed: set[str], label: str) -> None:
    unknown = {key for key in node if key not in allowed | ANNOTATIONS and not key.startswith("x-")}
    require(not unknown, f"{label}: untested keys {sorted(unknown)}")


def _exact_list(actual, expected: list[str], label: str) -> None:
    require(isinstance(actual, list) and all(type(x) is str for x in actual)
            and sorted(actual) == sorted(expected), f"{label}: expected exactly {expected!r}")


def _wire_profile(doc: dict, op: dict) -> None:
    profile = doc["x-proven-wire-profile"]
    require(profile["name"] == "general-v1", "wrong wire profile")
    for key, bound in (("bodyBytes", 1024), ("headerBytes", 8192), ("receiveSeconds", 5), ("sendSeconds", 5)):
        value = profile["limits"][key]
        require(type(value) is int and value == bound, f"wrong transport limit {key}")
    errors = profile["preDispatchErrors"]
    require(set(errors) == set(PROFILE_ERRORS), "wrong pre-dispatch status set")
    for code, values in PROFILE_ERRORS.items():
        _exact_list(errors[code], values, "preDispatchErrors." + code)
    for key in ("http", "path", "query", "body"):
        require(isinstance(profile[key], str) and profile[key].strip(), f"missing wire profile {key}")
    ids = op["x-proven-contract-ids"]
    require(isinstance(ids, list) and all(type(x) is str and x.strip() for x in ids)
            and len(set(ids)) == len(ids), "invalid contract ID list")


def _example_value(value, depth: int = 0) -> None:
    require(depth <= 8, "over-depth OpenAPI example")
    if isinstance(value, dict):
        for item in value.values():
            _example_value(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _example_value(item, depth + 1)
    elif isinstance(value, str):
        require(len(value.encode("utf-8")) <= 256, "overlong string example")
    else:
        require(type(value) in (bool, int), "null or noncanonical OpenAPI example value")


class Document:
    """Read inline or locally referenced schemas without depending on codegen names."""

    def __init__(self, value: dict):
        self.doc = value
        self.components = value.get("components", {})
        self.followed = set()

    def resolve(self, node: dict, group: str = "schemas") -> dict:
        visited = set()
        while "$ref" in node:
            _closed(node, {"$ref"}, "reference")
            ref = node["$ref"]
            require(ref.startswith(f"#/components/{group}/") and ref not in visited,
                    f"cyclic or misplaced reference {ref!r}")
            visited.add(ref)
            self.followed.add(ref)
            node = self.components[group][ref.rsplit("/", 1)[1]]
        require(isinstance(node, dict), "expected an object schema")
        return node

    def shape(self, node: dict, expected: str | dict, path: str) -> None:
        node = self.resolve(node)
        if isinstance(expected, dict) and "optional" in expected:
            expected = expected["optional"]  # missing is allowed, explicit null is forbidden
        if isinstance(expected, dict):
            _closed(node, {"type", "items", "maxItems", "minItems", "uniqueItems"}, path)
            require(node["type"] == "array" and node.get("minItems", 0) == 0
                    and node.get("uniqueItems", False) is False
                    and type(node["maxItems"]) is int and node["maxItems"] == expected["max"],
                    f"{path}: list shape, ordering or bounds")
            self.shape(node["items"], expected["list"], path + "[]")
        elif expected in MODELS:
            fields = MODELS[expected]
            self.object(node, fields, path)
            for name, kind in fields.items():
                self.shape(node["properties"][name], kind, path + "." + name)
        elif expected in LIMITS:
            _closed(node, {"type", "minimum", "maximum", "format"}, path)
            lo, hi = LIMITS[expected]
            require(node["type"] == "integer" and type(node["minimum"]) is int
                    and type(node["maximum"]) is int and (node["minimum"], node["maximum"]) == (lo, hi),
                    f"{path}: integer range must be [{lo}, {hi}]")
            if "format" in node:
                aliases = {"i32": {"int32", "i32"}, "i64": {"int64", "i64"},
                           "u32": {"uint32", "u32", "int64"}, "u64": {"uint64", "u64"}}
                require(node["format"] in aliases[expected], f"{path}: incompatible integer format")
        elif expected == "bool":
            _closed(node, {"type"}, path)
            require(node["type"] == "boolean", f"{path}: expected a boolean")
        elif expected == "Mode":
            _closed(node, {"type", "enum"}, path)
            require(node["type"] == "string", f"{path}: mode must be a string")
            _exact_list(node["enum"], MODES, path)
        elif expected == "string":
            _closed(node, {"type", "minLength", "maxLength"}, path)
            require(node["type"] == "string" and node.get("minLength", 0) == 0,
                    f"{path}: expected an ordinary string")
            # maxLength counts code points. The wire cases check the stronger byte limit.
            if "maxLength" in node:
                require(node["maxLength"] == 256, f"{path}: incompatible string bound")
        else:
            raise Mismatch(f"{path}: untested schema type {expected!r}")

    def object(self, node: dict, fields: dict, path: str) -> None:
        _closed(node, {"type", "properties", "required", "additionalProperties"}, path)
        require(node["type"] == "object" and node["additionalProperties"] is False
                and set(node["properties"]) == set(fields), f"{path}: expected closed fields {sorted(fields)}")
        required = [name for name, spec in fields.items()
                    if not (isinstance(spec, dict) and "optional" in spec)]
        _exact_list(node["required"], required, path + ".required")

    def error(self, node: dict, code: str) -> None:
        node = self.resolve(node)
        self.object(node, {"error": "string"}, code)
        field = self.resolve(node["properties"]["error"])
        _closed(field, {"type", "enum", "const"}, code + ".error")
        require(field.get("type") == "string" and ("enum" in field) != ("const" in field),
                f"{code}: the error code must be a bounded string")
        codes = field["enum"] if "enum" in field else [field["const"]]
        _exact_list(codes, ERRORS[code], code + ".error")

    def media(self, part: dict, group: str) -> dict:
        part = self.resolve(part, group)
        if group == "requestBodies":
            require(part["required"] is True, "echo request body must be required")
        require(set(part["content"]) == {"application/json"}, f"{group}: unsupported content type")
        return part["content"]["application/json"]

    def compare(self) -> dict:
        doc = self.doc
        require(doc["openapi"] == "3.1.0", "expected OpenAPI 3.1.0")
        require(doc["info"]["title"] == "Wire Echo" and doc["info"]["version"] == "1.0.0",
                "wrong application identity")
        require(set(doc["paths"]) == {"/echo"} and not doc.get("webhooks"),
                "unexpected or missing application operation")
        item = doc["paths"]["/echo"]
        _closed(item, {"post", "parameters"}, "/echo")
        op = item["post"]
        require(op["operationId"] == "echo" and not item.get("parameters") and not op.get("parameters")
                and not op.get("callbacks"), "unexpected echo binding, parameter or callback")
        require(set(op["responses"]) == {"200", *ERRORS}, "missing or untested response status")
        _wire_profile(doc, op)
        shapes = {"input": self.media(op["requestBody"], "requestBodies")}
        self.shape(shapes["input"]["schema"], "Probe", "input")
        for code, response in op["responses"].items():
            shapes[code] = self.media(response, "responses")
            node = shapes[code]["schema"]
            if code == "200":
                self.shape(node, "Probe", "output")
            else:
                self.error(node, code)
        for group, components in self.components.items():
            if group.startswith("x-"):
                continue
            require(group in {"schemas", "requestBodies", "responses"},
                    f"uncovered OpenAPI components: {group}")
            for name in components:
                ref = f"#/components/{group}/{name}"
                require(ref in self.followed, f"uncovered component {ref}")
        return shapes


def compare(raw: bytes) -> tuple[dict, dict]:
    try:
        doc = decoded(raw, oas=True)
        require(canonical(doc) + b"\n" == raw, "noncanonical OpenAPI serialization")
        _local(doc)
        require(isinstance(doc, dict), "OpenAPI document must be an object")
        return doc, Document(doc).compare()
    except (AttributeError, KeyError, TypeError, RecursionError) as exc:
        raise Mismatch(f"missing or malformed OpenAPI element: {exc}") from exc


def validate(raw: bytes, cases: list[Vector]) -> dict:
    """Run the pinned offline OAS validator and check examples against each direction."""
    doc, shapes = compare(raw)
    lock = LOCK.read_bytes()
    pins = dict(re.findall(r"^([a-z0-9-]+)==(\S+)", lock.decode(), re.MULTILINE))
    actual = {name: version(name) for name in pins}
    if actual != pins or not {"openapi-spec-validator", "jsonschema"} <= pins.keys():
        raise RuntimeError("expected the pinned T06 validator environment")
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError, ValidationError
    from openapi_spec_validator import OpenAPIV31SpecValidator
    from openapi_spec_validator import validate as validate_oas
    from openapi_spec_validator.validation.exceptions import OpenAPIValidationError

    try:
        validate_oas(doc, cls=OpenAPIV31SpecValidator)
        validators = {}
        examples_checked = 0
        for role, media in shapes.items():
            schema = media["schema"]
            wrapped = {"components": doc.get("components", {}), **schema}
            Draft202012Validator.check_schema(wrapped)
            validators[role] = Draft202012Validator(wrapped)
            examples = [media["example"]] if "example" in media else []
            for entry in media.get("examples", {}).values():
                require("value" in entry, f"{role}: expected an inline example value")
                examples.append(entry["value"])
            for example in examples:
                _example_value(example)
                validators[role].validate(example)
                examples_checked += 1
        for case in cases:
            if case.status == 200:
                validators["input"].validate(decoded(case.payload))
            if str(case.status) in validators:
                validators[str(case.status)].validate(case.body)
    except (SchemaError, ValidationError, OpenAPIValidationError) as exc:
        raise Mismatch(f"pinned validator rejected document or example: {exc}") from exc
    return {"versions": actual, "lockSha256": hashlib.sha256(lock).hexdigest(),
            "checkedSchemas": sorted(shapes), "operationIds": ["echo"], "documentExamples": examples_checked}
