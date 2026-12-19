"""Independent T06 checks for an inventory-v1 artifact and its actual HTTP body."""

import argparse
import hashlib
import json
import re
import sys
from importlib.metadata import version
from pathlib import Path

if not __package__:  # Direct invocation under python3 -I -B.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "contract"

from . import Stale, controller_run_id

# Expectations are transcribed from §§05.2–05.3, 07, 11.1 and C.1. The test
# never reads the app declaration, its IR or a generated operation registry.
ID = {"type": "integer", "minimum": 1, "maximum": 65535}
QUANTITY = {"type": "integer", "minimum": 1, "maximum": 1000000}
UNITS = {"type": "integer", "minimum": 0, "maximum": 1000000}
BOOL = {"type": "boolean"}
FIELDS = {
    "Health": {"ok": BOOL},
    "Item": {"id": ID, "available": UNITS},
    "Request": {"id": ID, "quantity": QUANTITY},
    "Receipt": {"id": ID, "reserved": QUANTITY, "available": UNITS},
    "Eligibility": {"id": ID, "can_reserve": BOOL},
}
EXAMPLES = {
    "Health": {"ok": True},
    "Item": {"id": 1, "available": 10},
    "Request": {"id": 1, "quantity": 3},
    "Receipt": {"id": 1, "reserved": 3, "available": 7},
    "Eligibility": {"id": 1, "can_reserve": True},
}
READ_ERRORS = {"400": ["bad_request"], "422": ["invalid_input"], "431": ["headers_too_large"]}
ITEM_ERRORS = {**READ_ERRORS, "404": ["unknown_product"]}
POST_ERRORS = {
    **ITEM_ERRORS,
    "400": ["bad_request", "invalid_json_profile"],
    "409": ["insufficient_stock"],
    "411": ["length_required"],
    "413": ["body_too_large"],
    "415": ["unsupported_media_type"],
}
WIRE_ERRORS = {
    **READ_ERRORS,
    "400": ["bad_request", "invalid_json_profile"],
    "404": ["route_not_found"],
    "405": ["method_not_allowed"],
    "411": ["length_required"],
    "413": ["body_too_large"],
    "415": ["unsupported_media_type"],
}
ID_PARAM = ("path", "id", ID, 1)
Q_PARAM = ("query", "quantity", QUANTITY, 3)
# method, path, success schema, parameters, errors and minimum claim set
OPERATIONS = {
    "health": ("get", "/health", "Health", [], READ_ERRORS, []),
    "get_inventory": ("get", "/inventory/{id}", "Item", [ID_PARAM], ITEM_ERRORS, ["V08", "V09", "V10"]),
    "reserve": (
        "post",
        "/reservations",
        "Receipt",
        [],
        POST_ERRORS,
        ["V01", "V02", "V03", "V04", "V05", "V06", "V07", "V08", "V10"],
    ),
    "can_reserve": (
        "get",
        "/inventory/{id}/can-reserve",
        "Eligibility",
        [ID_PARAM, Q_PARAM],
        ITEM_ERRORS,
        ["V08", "V10", "V11"],
    ),
}
LOCK = Path(__file__).with_name("requirements.lock")


class ContractError(ValueError):
    """The specimen violates the inventory-v1 contract."""


def checked_dependencies():
    lock = LOCK.read_bytes()
    pins = dict(re.findall(r"^([a-z0-9-]+)==(\S+)", lock.decode(), re.MULTILINE))
    actual = {name: version(name) for name in pins}
    if actual != pins or not {"openapi-spec-validator", "jsonschema"} <= pins.keys():
        raise RuntimeError("The validator installation differs from requirements.lock")
    return {"versions": actual, "lockSha256": hashlib.sha256(lock).hexdigest()}


def canonical(value):
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        + b"\n"
    )


def expect(label, actual, expected):
    # JSON true must not compare equal to 1, even in nested examples.
    if canonical(actual) != canonical(expected):
        raise ContractError(f"{label} expected {expected!r}, received {actual!r}")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def require_local_refs(node, models):
    """Do not let the validator fetch a URL or follow a reference to a file."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref":
                if value not in [f"#/components/schemas/{m}" for m in models]:
                    raise ContractError(f"unexpected schema reference {value!r}")
            elif key.startswith("$") or key == "externalValue":
                raise ContractError(f"unsupported reference or dialect key {key}")
            require_local_refs(value, models)
    elif isinstance(node, list):
        for item in node:
            require_local_refs(item, models)


def check_object(label, schema, fields):
    expect(
        f"{label} schema",
        schema,
        {
            "type": "object",
            "required": sorted(fields),
            "additionalProperties": False,
            "properties": fields,
        },
    )


def check_examples(label, schema, values, expected):
    from jsonschema import Draft202012Validator

    expect(f"{label} examples", values, expected)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    for value in values:
        validator.validate(value)


def check_media(label, content, schemas, *, model=None, codes=None):
    expect(f"{label} media", sorted(content), ["application/json"])
    media = content["application/json"]
    if model is not None:
        expect(f"{label} reference", media["schema"], {"$ref": f"#/components/schemas/{model}"})
        schema = schemas[model]
        expected = [EXAMPLES[model]]
    else:
        schema = media["schema"]
        check_object(label, schema, {"error": {"type": "string", "enum": codes}})
        expected = [{"error": code} for code in codes]
    if "examples" in media:
        expect(f"{label} media fields", sorted(media), ["examples", "schema"])
        values = [sample["value"] for sample in media["examples"].values()]
    else:
        expect(f"{label} media fields", sorted(media), ["example", "schema"])
        values = [media["example"]]
    check_examples(label, schema, values, expected)
    return len(values)


def check_wire(profile):
    expect("wire profile", profile["name"], "inventory-v1")
    expect(
        "wire limits",
        profile["limits"],
        {
            "headerBytes": 8192,
            "bodyBytes": 1024,
            "receiveSeconds": 5,
            "sendSeconds": 5,
        },
    )
    expect("pre-dispatch errors", profile["preDispatchErrors"], WIRE_ERRORS)
    # The complete reviewed prose is also locked by byte comparison. Check
    # coverage independently so dropping a section in both copies still fails.
    terms = {
        "http": (
            "HTTP/1.1",
            "Host",
            "CRLF",
            "Content-Length",
            "Transfer-Encoding",
            "Expect",
            "charset=utf-8",
        ),
        "path": ("Case-sensitive", "percent", "trailing slash", "ASCII", "leading zeros"),
        "query": ("percent", "ASCII", "unknown", "repeated", "leading zeros"),
        "body": (
            "ASCII",
            "id",
            "quantity",
            "duplicate",
            "escaped",
            "BOM",
            "fractions",
            "exponents",
            "quoted numbers",
            "minus",
            "zeros",
            "nesting",
            "whitespace",
        ),
    }
    for key, words in terms.items():
        missing = [term for term in words if term not in profile[key]]
        if missing:
            raise ContractError(f"wire profile {key} lacks {missing}")


def check_document(raw, profile):
    from jsonschema.exceptions import SchemaError, ValidationError
    from openapi_spec_validator import OpenAPIV31SpecValidator, validate

    if profile not in ("base", "extension"):
        raise ValueError(f"invalid profile {profile}")
    operations = {key: op for key, op in OPERATIONS.items() if key != "can_reserve" or profile == "extension"}
    models = {op[2] for op in operations.values()} | {"Request"}
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        if canonical(doc) != raw:
            raise ContractError("noncanonical OpenAPI serialization")
        expect("openapi", doc["openapi"], "3.1.0")
        expect("info", doc["info"], {"title": "Inventory Reservation API", "version": "0.1.0"})
        require_local_refs(doc, models)
        schemas = doc["components"]["schemas"]
        expect("models", sorted(schemas), sorted(models))
        for name in sorted(models):
            check_object(name, schemas[name], FIELDS[name])
        validate(doc, cls=OpenAPIV31SpecValidator)
        check_wire(doc["x-proven-wire-profile"])
        expect("paths", sorted(doc["paths"]), sorted(op[1] for op in operations.values()))
        results = {}
        for name, (method, path, ok, params, errors, claims) in operations.items():
            item = doc["paths"][path]
            expect(f"{path} methods", sorted(item), [method])
            op = item[method]
            expect(f"{path} operationId", op["operationId"], name)
            expect(f"{name} contract IDs", op["x-proven-contract-ids"], claims)
            actual = op.get("parameters", [])
            expect(f"{name} parameters", len(actual), len(params))
            for parameter, (where, key, schema, example) in zip(actual, params, strict=True):
                expect(
                    f"{name} {key}",
                    parameter,
                    {
                        "in": where,
                        "name": key,
                        "required": True,
                        "schema": schema,
                        "example": example,
                    },
                )
                check_examples(f"{name} {key}", schema, [parameter["example"]], [example])
            count = len(params)
            expect(f"{name} has body", "requestBody" in op, name == "reserve")
            if name == "reserve":
                expect("POST requires a body", op["requestBody"]["required"], True)
                count += check_media("POST body", op["requestBody"]["content"], schemas, model="Request")
            responses = op["responses"]
            expect(f"{name} statuses", sorted(responses), sorted({"200", *errors}))
            count += check_media(f"{name} 200", responses["200"]["content"], schemas, model=ok)
            for status, codes in errors.items():
                count += check_media(f"{name} {status}", responses[status]["content"], schemas, codes=codes)
            results[name] = {"examples": count, "statuses": sorted(responses), "claims": claims}
        return results
    except ContractError:
        raise
    except (ValidationError, SchemaError) as exc:
        raise ContractError(f"schema validation at {exc.json_path} failed: {exc.message}") from exc
    except (KeyError, TypeError, UnicodeError, ValueError, RecursionError) as exc:
        raise ContractError(str(exc)) from exc


def match_bytes(raw, other, label):
    if raw != other:
        raise ContractError(f"{label} differs from openapi.json")


def tamper_checks(raw, reference, profile):
    """Both a schema edit and an OAS-valid prose edit must be caught."""
    edits = {}
    schema = json.loads(raw)
    schema["components"]["schemas"]["Receipt"]["properties"]["reserved"]["minimum"] = 0
    prose = json.loads(raw)
    prose["paths"]["/health"]["get"]["responses"]["200"]["description"] += " edited"
    altered_schema = canonical(schema)
    try:
        check_document(altered_schema, profile)
    except ContractError as exc:
        if not str(exc).startswith("Receipt schema"):
            raise ContractError("wrong rejection for edited Quantity") from exc
        edits["range"] = {"sha256": hashlib.sha256(altered_schema).hexdigest(), "rejection": str(exc)}
    else:
        raise ContractError("edited Receipt was accepted")
    altered_prose = canonical(prose)
    check_document(altered_prose, profile)
    try:
        match_bytes(altered_prose, reference, "reference")
    except ContractError as exc:
        edits["description"] = {"sha256": hashlib.sha256(altered_prose).hexdigest(), "rejection": str(exc)}
    else:
        raise ContractError("edited description matched reference bytes")
    return edits


def check_bundle(report, files):
    raw = files["document"]
    report["sha256"] = {name: hashlib.sha256(value).hexdigest() for name, value in files.items()}
    report["operations"] = check_document(raw, report["profile"])
    for key in ("reference", "embedded", "httpBody"):
        match_bytes(raw, files[key], key)
    report["tamper"] = tamper_checks(raw, files["reference"], report["profile"])


def wire_identity(body, report, document):
    """Correlate the saved body with the wire harness before giving T06 credit."""
    relative = "T06/openapi.http.json"
    if body.parent.name != "T06" or body.name != "openapi.http.json" or body.parent.is_symlink():
        raise Stale(f"expected a wire capture named {relative}")
    path = body.parent.parent / "wire.json"
    if path.is_symlink() or not path.is_file():
        raise Stale("missing independent wire record")
    raw = path.read_bytes()
    try:
        wire = json.loads(raw, object_pairs_hook=unique)
        digest = hashlib.sha256(document).hexdigest()
        if (
            wire["runId"] != report["runId"]
            or wire["profile"] != report["profile"]
            or wire["scope"] != "wire"
            or wire["openapiSha256"] != digest
        ):
            raise Stale("wire record belongs to different inputs")
        observed = wire["results"]["T06"]
        if observed["status"] != "PASS" or observed["openapiBody"] != relative:
            raise Stale("missing passing T06 capture")
        production = wire["sha256"]["production"]
        if not re.fullmatch(r"[a-f0-9]{64}", production):
            raise Stale("invalid production digest")
    except (KeyError, TypeError, json.JSONDecodeError, ContractError) as exc:
        raise Stale("malformed wire evidence") from exc
    return {"productionSha256": production, "recordSha256": hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--profile", required=True, choices=["base", "extension"])
    parser.add_argument("--run-id", help="controller ID, or set PROVEN_RUN_ID")
    for key in ("document", "reference", "embedded", "http-body"):
        parser.add_argument(f"--{key}", type=Path, required=True)
    args = parser.parse_args()
    report = {"suite": "T06", "profile": args.profile}
    try:
        report["runId"] = controller_run_id(args.run_id)
        report["validator"] = checked_dependencies()
        paths = {
            "document": args.document,
            "reference": args.reference,
            "embedded": args.embedded,
            "httpBody": args.http_body,
        }
        for key, path in paths.items():
            if path.is_symlink() or not path.is_file():
                raise Stale(f"expected a regular {key} artifact")
        for key in ("reference", "httpBody"):
            if any(paths[key].samefile(path) for name, path in paths.items() if name != key):
                raise Stale(f"{key} must have an independent origin")
        files = {name: path.read_bytes() for name, path in paths.items()}
        report["wire"] = wire_identity(args.http_body, report, files["document"])
        check_bundle(report, files)
        report["status"] = "PASS"
        code = 0
    except Stale as exc:
        report.update(status="ERROR", reason=str(exc))
        code = 3
    except ContractError as exc:
        report.update(status="FAIL", reason=str(exc))
        code = 5
    except Exception as exc:  # noqa: BLE001 - preserve unexpected validator failures as tool errors.
        report.update(status="ERROR", reason=f"{type(exc).__name__}: {exc}")
        code = 6
    report["exit"] = code
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
