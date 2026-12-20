"""Independent, task-specific OpenAPI projection for the closed general profile.

The controller also validates the document with the pinned OAS tool.
"""

import re
from dataclasses import dataclass, field

from support import decode, need, packed

U32 = (0, 4294967295)
SLOT = (1, 2)
SCORE = (0, 100)


@dataclass(frozen=True)
class Route:
    key: str
    output: dict
    body: dict | None = None
    parameters: dict = field(default_factory=dict)
    errors: dict = field(default_factory=dict)


READY = {"/ready": Route("ready", {"ready": True})}
POLL = {("path", "id"): SLOT}
ABSENT = {"404": "unknown_poll"}
ROUTES = {
    "G7": {
        "/polls": Route("create_poll", {"id": SLOT}, {"id": SLOT}, errors={"409": "poll_exists"}),
        "/polls/{id}": Route("get_poll", {"id": SLOT}, parameters=POLL, errors=ABSENT),
        "/polls/{id}/votes": Route("vote", {"id": SLOT, "option": SLOT, "count": (1, 100)},
                                   {"option": SLOT}, POLL, {**ABSENT, "409": "option_full"}),
        "/polls/{id}/results": Route("results", {"id": SLOT, "first": SCORE, "second": SCORE},
                                     parameters=POLL, errors=ABSENT),
    },
    "AI01": READY,
    "AI02": {**READY, "/version": Route("version", {"version": (1, 1)})},
    "AI04": {"/larger": Route("larger", {"value": U32}, {"x": U32, "y": U32})},
    "AI05": {"/advance": Route("advance", {"value": (1, 100)}, {"value": (0, 99)})},
    "AI06": {"/use": Route("spend", {"remaining": (0, 9)}, {}, errors={"409": "empty"}),
             "/remaining": Route("remaining", {"remaining": (0, 10)})},
    "AI09": {"/grade": Route("grade", {"passing": bool}, parameters={("query", "score"): SCORE})},
    "AI10": READY,
}
METHODS = {"get", "post", "put", "patch", "delete", "trace", "options", "head"}
CONSTRAINTS = {"allOf", "anyOf", "oneOf", "not", "if", "then", "else", "patternProperties",
               "propertyNames", "dependentRequired", "dependentSchemas", "unevaluatedProperties",
               "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "maxProperties", "minProperties"}


def mapping(obj):
    need(isinstance(obj, dict), "expected an OpenAPI object")
    return obj


def resolve(doc, obj):
    seen = set()
    while "$ref" in mapping(obj):
        ref = obj["$ref"]
        need(isinstance(ref, str) and ref.startswith("#/") and ref not in seen
             and obj.keys() <= {"$ref", "description", "summary"}, "ambiguous or unsafe schema reference")
        seen.add(ref)
        obj = doc
        for key in ref[2:].split("/"):
            obj = mapping(obj).get(key.replace("~1", "/").replace("~0", "~"))
    return obj


def shape(doc, obj):
    obj = resolve(doc, obj)
    need(obj.get("type") == "object" and obj.get("additionalProperties") is False,
         "JSON object is not closed")
    need(not obj.keys() & CONSTRAINTS, "unexpected object constraints")
    props = mapping(obj.get("properties", {}))
    required = obj.get("required", [])
    need(isinstance(required, list) and all(isinstance(k, str) for k in required)
         and len(required) == len(props) and set(required) == set(props), "mismatched required fields")
    return props


def scalar(doc, obj, domain, incoming):
    obj = resolve(doc, obj)
    need(not obj.keys() & CONSTRAINTS, "unexpected scalar constraints")
    if domain is bool or domain is True:
        need(obj.get("type") == "boolean", "expected boolean")
        values = [True, False] if domain is bool else [True]
    else:
        lo, hi = domain
        need(obj.get("type") == "integer", "expected integer")
        if "const" in obj and lo == hi:
            lower, upper = obj.get("minimum", lo), obj.get("maximum", hi)
        else:
            lower, upper = obj.get("minimum"), obj.get("maximum")
        need(type(lower) is int and type(upper) is int and 0 <= lower <= lo <= hi <= U32[1]
             and hi <= upper <= U32[1], "numeric bounds omit an admissible value or exceed u32")
        need(not incoming or (lower, upper) == domain, "different numeric input domain")
        values = [lo] if lo == hi else [lo, hi]
    if "const" in obj:
        need(packed(values) == packed([obj["const"]]), "incompatible constant")
    if "enum" in obj:
        allowed = obj["enum"]
        need(isinstance(allowed, list), "invalid enumeration")
        entries = {packed(x) for x in allowed}
        if isinstance(domain, tuple):
            lo, hi = domain
            need(hi - lo < len(entries) and all(packed(n) in entries for n in range(lo, hi + 1)),
                 "enumeration omits values")
        else:
            need(all(packed(x) in entries for x in values), "enumeration omits values")


def model(doc, obj, expected, incoming):
    found = shape(doc, obj)
    need(found.keys() == expected.keys(), "different object fields")
    for name in found:
        scalar(doc, found[name], expected[name], incoming)


def codes(doc, obj, *, prop=False, depth=0):
    need(depth <= 8, "nested error schema")
    obj = resolve(doc, obj)
    for union in ("oneOf", "anyOf"):
        if union in obj:
            need(isinstance(obj[union], list) and obj[union], "empty error union")
            return set().union(*(codes(doc, x, prop=prop, depth=depth + 1) for x in obj[union]))
    if prop:
        allowed = [obj["const"]] if "const" in obj else obj.get("enum")
        need(obj.get("type", "string") == "string" and isinstance(allowed, list)
             and all(isinstance(x, str) for x in allowed), "unbounded error codes")
        return set(allowed)
    props = shape(doc, obj)
    need(set(props) == {"error"}, "invalid error object")
    return codes(doc, props["error"], prop=True, depth=depth + 1)


def media(doc, obj):
    content = mapping(resolve(doc, obj).get("content"))
    need(set(content) == {"application/json"}, "unexpected media")
    return mapping(content["application/json"]).get("schema")


def operation(doc, path, item, route, task):
    post = route.body is not None
    method = "post" if post else "get"
    need(set(item) & METHODS == {method}, f"wrong methods for {path}")
    op = mapping(item[method])
    need(op.get("operationId") == route.key, f"wrong operationId for {path}")
    ids = op.get("x-proven-contract-ids")
    need(isinstance(ids, list) and all(isinstance(s, str) and s.strip() and
         s.upper() not in {"PASS", "PROVED", "UNVERIFIED", "TESTED", "FAIL"} for s in ids)
         and len(ids) == len(set(ids)), "invalid contract IDs")
    need(ids or task not in {"G7", "AI06"}, "stateful operation has no contract ID")
    found = {}
    for owner in (item, op):
        params = owner.get("parameters", [])
        need(isinstance(params, list), "wrong parameter collection")
        for raw in params:
            param = resolve(doc, raw)
            key = param.get("in"), param.get("name")
            need(all(isinstance(x, str) for x in key) and key not in found
                 and param.get("required") is True, "mismatched or duplicate parameter")
            found[key] = param.get("schema")
    need(found.keys() == route.parameters.keys(), "different path or query parameters")
    for key, schema in found.items():
        scalar(doc, schema, route.parameters[key], True)
    need(post == ("requestBody" in op), "unexpected body declaration")
    if post:
        body = resolve(doc, op["requestBody"])
        need(body.get("required") is True, "optional request body")
        model(doc, media(doc, body), route.body, True)
    errors = {"400": {"bad_request"}, "422": {"invalid_input"}, "431": {"headers_too_large"}}
    if post:
        errors["400"].add("invalid_json_profile")
        errors.update({"411": {"length_required"}, "413": {"body_too_large"},
                       "415": {"unsupported_media_type"}})
    errors.update({status: {code} for status, code in route.errors.items()})
    results = mapping(op.get("responses"))
    need(set(results) == set(errors) | {"200"}, f"wrong response codes for {path}")
    model(doc, media(doc, results["200"]), route.output, False)
    for status, expected in errors.items():
        need(codes(doc, media(doc, results[status])) == expected, f"wrong errors for {path} {status}")
    return {"operationId": route.key, "contractIds": ids, "method": method.upper(), "path": path}


def check(task, raw):
    doc = mapping(decode(raw))
    need(packed(doc) + b"\n" == raw and doc.get("openapi") == "3.1.0", "noncanonical OpenAPI")
    profile = packed(doc.get("x-proven-wire-profile")).decode().lower()
    need("general-v1" in profile and "8192" in profile and "1024" in profile and "invalid_input" in profile
         and "route_not_found" in profile and "method_not_allowed" in profile,
         "wire limits or pre-dispatch errors missing")
    need(not re.search(rb'"\$ref":"(?!#/)', raw), "nonlocal reference")
    paths = mapping(doc.get("paths"))
    expected = ROUTES[task]
    need(paths.keys() == expected.keys(), "different operation paths")
    return [operation(doc, path, resolve(doc, paths[path]), route, task) for path, route in expected.items()]
