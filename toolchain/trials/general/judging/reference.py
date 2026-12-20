"""Independent data projections. Only the reviewer and frozen expectations supply values."""

import re
import sys
from pathlib import Path

from sealed import digest, encode, fields, file, need, parse, pins, token

ROOT = Path(__file__).resolve().parents[4]
FROZEN = ROOT / "tests/trials/frozen"
ORACLES = ROOT / "tests/trials/oracles"
LIMIT = 2**32 - 1


def sources(raw):
    """Authenticate private oracle inputs using the original assignment inventory."""
    stored = raw["evidence/materials.json"]
    need(stored == file(FROZEN / "manifest.json"), "different independent catalogue")
    manifest = parse(stored)
    expected = manifest["evaluators"]
    actual = pins({key: file(ORACLES / key) for key in ("support.py", "document.py")})
    need(
        digest(encode(expected)[:-1]) == manifest["evaluatorSha256"]
        and all(value == expected[key] for key, value in actual.items()),
        "independent schema evaluator changed",
    )
    need(
        all(
            value == manifest["fixtures"][key]
            for key, value in {
                parse(raw["criteria.json"])["task"] + "/checks.json": digest(raw["checks.json"]),
                parse(raw["criteria.json"])["task"] + "/criteria.json": digest(
                    raw["criteria.json"]
                ),
            }.items()
        ),
        "wire oracle or intent differs from the original catalogue",
    )

    def frozen(project, name):
        key = "definitions/" + project + "-api/" + name + ".json"
        data = file(FROZEN / key)
        need(digest(data) == manifest["fixtures"][key], "different frozen policy record")
        return parse(data)

    # The independent pre-trial samples provide the shared serialization rules,
    # assumptions and generic control edit. No candidate output is an input.
    fixed = frozen("ready", "reference")
    post = frozen("advance", "reference")
    get_example = next(iter(fixed["paths"].values()))["get"]
    post_example = next(iter(post["paths"].values()))["post"]

    def errors(example):
        return {code: row for code, row in example["responses"].items() if code != "200"}

    claims = frozen("ready", "claims")
    return {
        "assumptions": claims["assumptions"],
        "limitations": claims["limitations"],
        "wire": fixed["x-proven-wire-profile"],
        "GET": errors(get_example),
        "POST": errors(post_example),
        "control": frozen("advance", "mutations"),
    }


def check_document(task, raw):
    # The two modules are checked before import in sources(). Only the
    # trusted repository's private reference oracle is on this path.
    sys.path.insert(0, str(ORACLES))
    try:
        import document
        import support

        need(
            all(
                Path(m.__file__).resolve() == ORACLES / (m.__name__ + ".py")
                for m in (document, support)
            ),
            "shadowed oracle module",
        )
        try:
            return document.check(task, raw)
        except support.Rejection as exc:
            raise ValueError(f"independent schema check: {exc}") from exc
    finally:
        sys.path.pop(0)


def scalar(value):
    """Public assignments use required booleans or bounded unsigned numbers."""
    if value == "bool":
        return {"type": "boolean"}
    if value == "u32":
        value = [0, LIMIT]
    need(
        type(value) is list
        and len(value) == 2
        and all(type(i) is int for i in value)
        and 0 <= value[0] <= value[1] <= LIMIT,
        "expected bool, u32 or an inclusive unsigned integer pair",
    )
    return {"type": "integer", "minimum": value[0], "maximum": value[1]}


def typed(spec, value):
    if spec["type"] == "boolean":
        return type(value) is bool
    return type(value) is int and spec["minimum"] <= value <= spec["maximum"]


def record(properties):
    return {
        "type": "object",
        "properties": properties,
        "required": sorted(properties),
        "additionalProperties": False,
    }


def member(name):
    need(
        type(name) is str and re.fullmatch("[a-zA-Z][a-zA-Z0-9_]*", name),
        "invalid public identifier",
    )
    return name


def accepts(model, value):
    need(
        type(value) is dict
        and value.keys() == model["properties"].keys()
        and all(typed(model["properties"][k], v) for k, v in value.items()),
        "model omits a required value or changes its type",
    )


def content(payload):
    return {"content": {"application/json": payload}}


def business(code):
    token(code)
    media = {
        "schema": record({"error": {"type": "string", "enum": [code]}}),
        "example": {"error": code},
    }
    return {"description": code[0].upper() + code[1:].replace("_", " "), **content(media)}


def document_data(data, rules, probes, claims, common):
    """No executable, submitted schema, IR, generator or application argument."""
    fields(data, "title version models examples routes wire", "independent schema")
    need(
        all(type(v) is str and v.strip() for v in (data["title"], data["version"]))
        and data["routes"].keys() == rules["operations"].keys() == claims.keys()
        and data["examples"].keys() <= data["models"].keys()
        and data["wire"].keys() <= {"body", "query", "path"}
        and all(type(v) is str and v.strip() for v in data["wire"].values()),
        "unexpected schema, documentation or operation roster",
    )
    models = {
        member(name): record({member(k): scalar(v) for k, v in row.items()})
        for name, row in data["models"].items()
    }
    for name, value in data["examples"].items():
        accepts(models[name], value)

    def media(name):
        member(name)
        need(name in models, "absent schema model")
        item = {"schema": {"$ref": "#/components/schemas/" + name}}
        if name in data["examples"]:
            item["example"] = data["examples"][name]
        return item

    paths = {}
    for operation, rule in rules["operations"].items():
        shape = data["routes"][operation]
        need(
            "ok" in shape and shape.keys() <= {"ok", "body", "path", "query", "examples"},
            "unexpected route fields",
        )
        verb = rule["method"]
        post = verb == "POST"
        need(post or "body" not in shape, "GET with a body")
        responses = {"200": {"description": "OK", **content(media(shape["ok"]))}, **common[verb]}
        for case in rule["decisions"].values():
            expected = probes[case]
            code = str(expected["status"])
            if code == "200":
                accepts(models[shape["ok"]], expected["body"])
            else:
                need(code not in responses, "duplicate business status")
                responses[code] = business(expected["body"]["error"])
        row = {
            "operationId": member(operation),
            "responses": responses,
            "x-proven-contract-ids": sorted(claims[operation]),
        }
        if post:
            request = (
                media(shape["body"]) if "body" in shape else {"schema": record({}), "example": {}}
            )
            row["requestBody"] = {"required": True, **content(request)}
        parameters = []
        examples = dict(shape.get("examples", {}))
        for origin in ("path", "query"):
            for name, value in sorted(shape.get(origin, {}).items()):
                schema = scalar(value)
                item = {"in": origin, "name": member(name), "required": True, "schema": schema}
                if name in examples:
                    item["example"] = examples.pop(name)
                    need(typed(schema, item["example"]), "invalid parameter example")
                parameters.append(item)
        need(not examples, "example for absent parameter")
        if parameters:
            row["parameters"] = parameters
        paths.setdefault(rule["template"], {})[verb.lower()] = row
    return encode(
        {
            "openapi": "3.1.0",
            "info": {"title": data["title"], "version": data["version"]},
            "components": {"schemas": models},
            "paths": paths,
            "x-proven-wire-profile": {**common["wire"], **data["wire"]},
        }
    )


def syntax_control(common, selected, operations):
    """Project the independent isolated invalid-syntax control onto the named action."""
    fields(selected, "operationId propertyId", "mutation selection")
    op = member(selected["operationId"])
    target = operations[op]
    need(selected["propertyId"] in target["claims"], "unknown mutation property")
    suite = parse(encode(common["control"]))
    (edit,) = [case["edit"] for case in suite["cases"] if case["kind"] == "SYNTAX"]
    edit.update(selected)
    edit["before"] = (
        f"    proven_constant_{op}()"
        if target["binding"] == "constant"
        else f"            let t = dispatch(s, Command::Call_{op}(c));"
    )
    return encode(suite)
