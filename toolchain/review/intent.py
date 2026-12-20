"""SI01 application review cards and checks on independent expectations.

These are typed contract examples and structural consistency checks.
Only the verifier can check a proof, and HTTP behavior needs a live test.
"""

from __future__ import annotations

import ast
import re
import tomllib

from authority import (
    HERE,
    INPUTS,
    INTENT_REVISION,
    INTENT_SHA,
    compact,
    digest,
    object_at,
    pinned,
    require,
)
from mapping import G7, SPEC, bytes_term

from examples import ORACLE_SHA, samples

ANSWERS_SHA = "af0c589445cd4b89c0e094d93edbcfdc4c5f21ff79c187d39d100d577c08bfd5"
INTENT = "docs/reviews/intent-v1.md"
CARDS = {
    "get_inventory": (
        "| get_inventory |",
        "Read one ID between 1 and 65535 on a valid two-item stock.",
        "A known ID yields that exact ID and its quantity, including zero. Any other valid ID gives 404 unknown_product.",
        "Both stocks stay unchanged on every read.",
    ),
    "reserve": (
        "| reserve |",
        "Accept an ID from 1 to 65535 and quantity from 1 to 1000000. Neither membership nor sufficient stock is a premise.",
        "An unknown ID gives 404 unknown_product. An excessive order gives 409 insufficient_stock. Otherwise 200 returns the ID, requested quantity and new stock, including zero.",
        "For success, new stock plus quantity equals old stock over natural numbers. The other item stays unchanged. Each rejection preserves both.",
    ),
    "hello": (
        "* Hello World",
        "GET with no fields.",
        "Return the exact string Hello, world! in the message field.",
        "Read and write no business state.",
    ),
    "echo": (
        "* The [Echo fixture]",
        "POST a closed Probe with its nested Detail, required fields and optional revision. Omission is distinct from null.",
        "Return all accepted fields with values, primitive types, list order and omitted fields preserved. No business rejection.",
        "Read and write no business state.",
    ),
    "health": (
        "| health |",
        "GET with no fields.",
        "Return the boolean true in the ok field.",
        "Read and write no business state.",
    ),
    "openapi": (
        "serves its own exact OpenAPI bytes",
        "GET the technical schema route with no fields.",
        "Return this application's complete generated OpenAPI document.",
        "Read and write no business state.",
    ),
}


def reference(source, phrase):
    lines = source.decode().splitlines()
    matches = [i for i, line in enumerate(lines, 1) if phrase in line]
    require(len(matches) == 1, f"ambiguous owner statement {phrase}")
    return {"path": INTENT, "line": matches[0], "revision": INTENT_REVISION, "sha256": INTENT_SHA}


def fields(registry, key, model, field):
    return registry["components"]["schemas"][model]["properties"][field][key]


def numeric(kind, lower, upper, requested):
    return {
        "field": kind,
        "inclusive": [lower, upper],
        "examples": [
            {"value": value, "accepted": lower <= value <= upper}
            for value in dict.fromkeys((lower - 1, lower, lower + 1, *requested, upper - 1, upper, upper + 1))
        ],
    }


def inventory(gen, app, controller):
    # Independently identify the reviewed formulas before interpreting
    # their bounded fragment. No opaque formula receives evaluator credit.
    formulas = app["specs/Contract.antt"].decode()
    for fragment in (
        "ValidStock s = (s.a ≤ 1000000) × (s.b ≤ 1000000)",
        "((r.id ≡ 1) × (r.quantity ≤ s.a)) ⊎ ((r.id ≡ 2) × (r.quantity ≤ s.b))",
        "Branch s r UnknownProduct = (r.id ≢ 1) × (r.id ≢ 2)",
        "((r.id ≡ 1) × (s.a < r.quantity)) ⊎ ((r.id ≡ 2) × (s.b < r.quantity))",
        "(v.id ≡ r.id) × (v.reserved ≡ r.quantity)",
        "(t.a + r.quantity ≡ s.a)",
        "(t.b + r.quantity ≡ s.b)",
        "Refusal s t UnknownProduct = t ≡ s",
        "Refusal s t InsufficientStock = t ≡ s",
        "Frame s r o = (r.id ≢ 1 → o.next.a ≡ s.a) × (r.id ≢ 2 → o.next.b ≡ s.b)",
        "(v.id ≡ i) × (((i ≡ 1) × (v.available ≡ s.a)) ⊎ ((i ≡ 2) × (v.available ≡ s.b)))",
        "Read s i MissingProduct = (i ≢ 1) × (i ≢ 2)",
    ):
        require(formulas.count(fragment) == 1, f"unresolved inventory fragment {fragment}")
    require(b"Stock { a: 10, b: 4 }" in app["state/Stock.rt"], "changed initial stock")
    rules = object_at(gen, "ir.json")["scalar"]
    oas = object_at(gen, "openapi.json")
    require(
        gen["openapi.json"] == controller["tests/contract/reference/base.openapi.json"],
        "unexpected interface",
    )
    for model, field, kind in (
        ("Item", "id", "Id"),
        ("Item", "available", "Units"),
        ("Receipt", "available", "Units"),
        ("Receipt", "id", "Id"),
        ("Receipt", "reserved", "Quantity"),
        ("Request", "id", "Id"),
        ("Request", "quantity", "Quantity"),
    ):
        require(
            fields(oas, "minimum", model, field) == rules[kind]["min"]
            and fields(oas, "maximum", model, field) == rules[kind]["max"],
            f"inconsistent schema bound {model}.{field}",
        )
    expected = pinned(HERE / "anchors/inventory.json", ANSWERS_SHA)
    require(
        expected["sourceSha256"] == digest(controller[expected["source"]]) == ORACLE_SHA,
        "different independent model",
    )
    inputs = list(dict.fromkeys(samples()))
    require(len(inputs) == len(expected["examples"]), "incomplete independent cases")
    for row, (s, op, item, q) in zip(expected["examples"], inputs, strict=True):
        require(
            (row["stock"], row["operationId"], row["id"], row["quantity"]) == (list(s), op, item, q),
            "different independent example",
        )
        check_decision(rules, s, op, item, q, row["decision"])
        if "reads" in row:
            for when, state in (("before", s), ("after", row["decision"]["stock"])):
                for identity, answer in zip((1, 2), row["reads"][when], strict=True):
                    check_decision(rules, state, "get_inventory", identity, None, answer)
    require("g7-fixed-health = record { ok = true; }" in gen[SPEC].decode(), "health response is not true")
    success = oas["paths"]["/health"]["get"]["responses"]["200"]["content"]["application/json"]
    require(
        compact(success["example"]) == compact({"ok": True}), "health differs from the reference response"
    )
    return {
        "source": expected["source"],
        "sourceSha256": ORACLE_SHA,
        "examplesSha256": ANSWERS_SHA,
        "examples": expected["examples"],
        "invariant": numeric("each stock", 0, 1000000, [4, 10]),
        "origin": "The initial pair is (10,4). Other pairs are arbitrary invariant-satisfying states. No reachability claim. Paired reads before and after the reviewed reservation branches are in review.json.",
    }


def check_decision(rules, s, op, item, q, d):
    def admitted(kind, value):
        return type(value) is int and rules[kind]["min"] <= value <= rules[kind]["max"]

    allowed = admitted("Id", item) and (op == "get_inventory" or admitted("Quantity", q))
    status = 200
    if not allowed:
        status = 422
    elif item not in (1, 2):
        status = 404
    elif op == "reserve" and s[item - 1] < q:
        status = 409
    unchanged = status != 200 or op == "get_inventory"
    require(d["entered"] is allowed and d["status"] == status, f"wrong branch for {s}, {item}, {q}")
    if unchanged:
        require(d["stock"] == list(s), "unexpected state change")
    if status != 200:
        require(
            d["body"]
            == {"error": {422: "invalid_input", 404: "unknown_product", 409: "insufficient_stock"}[status]},
            "wrong refusal",
        )
        return
    after = d["stock"]
    body = d["body"]
    require(
        body["id"] == item
        and body["available"] == after[item - 1]
        and all(admitted("Units", v) for v in after),
        "identity, bound or availability mismatch",
    )
    if op == "reserve":
        require(
            body["reserved"] == q and after[item - 1] + q == s[item - 1] and after[2 - item] == s[2 - item],
            "independent balance or frame mismatch",
        )


def echo(app, gen, controller):
    source = "tests/general/expect.py"
    tree = ast.parse(controller[source])
    values = {
        row.targets[0].id: ast.literal_eval(row.value)
        for row in tree.body
        if isinstance(row, ast.Assign)
        and isinstance(row.targets[0], ast.Name)
        and row.targets[0].id in {"LIMITS", "MODES", "MODELS", "ROUTES"}
    }
    decl = tomllib.loads(app["api.toml"].decode())
    require(
        decl == tomllib.loads(controller["tests/general/api.toml"].decode())
        and decl["model"] == values["MODELS"]
        and decl["route"] == values["ROUTES"]
        and decl["enum"]["Mode"] == values["MODES"],
        "independent Echo declaration mismatch",
    )
    spec = gen[SPEC].decode()
    require(
        "EchoEqual a (Echoed value) = value ≡ a.r" in spec
        and "Rule_echo a result = EchoEqual a result" in spec,
        "Echo result must preserve the entire accepted value",
    )
    schemas = object_at(gen, "openapi.json")["components"]["schemas"]
    examples = []
    for model, fields in values["MODELS"].items():
        schema = schemas[model]
        require(
            schema["additionalProperties"] is False and schema["properties"].keys() == fields.keys(),
            f"open or changed {model}",
        )
        for field, t in fields.items():
            name = model + "." + field
            visible = schema["properties"][field]
            optional = isinstance(t, dict) and "optional" in t
            require((field not in schema["required"]) == optional, f"wrong optionality of {name}")
            examples.append({"field": name, "omissionAccepted": optional, "nullAccepted": False})
            kind = t["optional"] if optional else t
            if isinstance(kind, dict):
                require(
                    visible["type"] == "array" and visible["maxItems"] == kind["max"],
                    f"wrong list size {name}",
                )
                examples.append(numeric(name + ".length", 0, kind["max"], []))
                name += "[]"
                visible, kind = visible["items"], kind["list"]
            if kind in values["LIMITS"]:
                lo, hi = values["LIMITS"][kind]
                require(
                    visible == {"type": "integer", "minimum": lo, "maximum": hi},
                    f"wrong signedness or width {name}",
                )
                examples.append(numeric(name, lo, hi, [0]))
            elif kind == "string":
                require(
                    visible == {"type": "string", "maxLength": 256} and "G.string256" in gen[G7].decode(),
                    f"wrong string profile {name}",
                )
                examples.append(numeric(name + ".decodedUtf8Bytes", 0, 256, []))
            elif kind == "Mode":
                require(visible["enum"] == values["MODES"], "wrong enum values")
                examples.append(
                    {"field": name, "accepted": values["MODES"], "rejected": ["", "BUSY", "unknown"]}
                )
            elif kind == "bool":
                require(visible == {"type": "boolean"}, "wrong boolean schema")
                examples.append({"field": name, "accepted": [False, True], "rejected": [0, 1, "true"]})
            else:
                require(
                    kind == "Detail" and visible == {"$ref": "#/components/schemas/Detail"},
                    "wrong nested model",
                )
    return {
        "source": source,
        "sourceSha256": digest(controller[source]),
        "examples": examples,
        "origin": "Bounds are on integers and lengths. A negative length is outside the domain. The wire suite independently checks decoded byte lengths.",
    }


def hello(gen, controller):
    value = object_at(gen, "bindings.json")["hello"]["binding"]["value"]
    expected = {"message": "Hello, world!"}
    require(
        compact(value) == compact(expected)
        and gen["openapi.json"] == controller[INPUTS + "references/hello.json"],
        "the greeting or independent schema changed",
    )
    rule = "g7-fixed-hello = record { message = " + bytes_term(expected["message"]) + "; }"
    require(rule in gen[SPEC].decode(), "greeting changed in the formal definition")
    return {
        "source": INTENT,
        "sourceSha256": INTENT_SHA,
        "examples": [
            {"fields": {}, "status": 200, "body": expected},
            {"fields": {"unexpected": 1}, "status": 422},
        ],
        "origin": "A constant, stateless typed response. Byte encoding is tested independently.",
    }


def review(project, app, gen, controller, mapping):
    require(digest(controller[INTENT]) == INTENT_SHA, "changed owner intent")
    owner_path = "docs/reviews/owner-decisions.md"
    technical_path = "docs/reviews/intent-technical.md"
    owner = controller[owner_path].decode().split("## Expanded operation intent", 1)[1]
    technical = controller[technical_path].decode()
    require(
        INTENT_SHA in owner
        and INTENT_SHA in technical
        and INTENT_REVISION in owner
        and INTENT_REVISION in technical
        and "This decision covers semantics only." in owner,
        "missing or conflicting scope of owner or technical review",
    )
    if project == "inventory":
        boundary = inventory(gen, app, controller)
    elif project == "echo":
        boundary = echo(app, gen, controller)
    elif project == "hello":
        boundary = hello(gen, controller)
    else:
        raise ValueError(f"No reviewed operation intent for {project}")
    trust = {}
    for number, line in enumerate(controller["Proven-PRD.md"].decode().splitlines(), 1):
        m = re.fullmatch(r"\| (A0[1-6]) \| (.*) \| (.*) \|", line)
        if m:
            trust[m[1]] = {"assumption": m[2], "control": m[3], "path": "Proven-PRD.md", "line": number}
    require(len(trust) == 6, "missing trust statements")
    descriptions = {}
    for name, row in mapping["operations"].items():
        phrase, inputs, decision, frame = CARDS[name]
        references = [tag for tag, data in mapping["properties"].items() if data["operationId"] == name]
        assumptions = sorted(
            set(row["policy"]["assumptions"])
            | {tag for claim in references for tag in mapping["properties"][claim]["assumptions"]}
        )
        require(set(assumptions) <= trust.keys(), "unmapped trust assumption")
        descriptions[name] = {
            "inputs": inputs,
            "result": decision,
            "effect": frame,
            "premise": "Apply the declared field domains before the call. Malformed input has no state effect.",
            "invalid": "400 for malformed bytes and 422 for field validation failures, subject to transport precedence.",
            "declaration": row["manifest"],
            "intent": reference(controller[INTENT], phrase),
            "properties": references,
            "assumptions": assumptions,
            "formulas": row["formulas"],
            "selector": row["selector"],
        }
        if name in {"health", "openapi", "hello"}:
            route = row["route"]
            require(
                row["access"] == "none"
                and "get" in route
                and not any(route.get(k) for k in ("body", "path", "query"))
                and {"200", "400", "422"} <= row["responses"].keys()
                and row["responses"]["422"] == ["invalid_input"],
                f"changed no-field rule {name}",
            )
            payload = (
                {"openapiSha256": digest(gen["openapi.json"])}
                if name == "openapi"
                else {"body": {"ok": True} if name == "health" else {"message": "Hello, world!"}}
            )
            descriptions[name]["examples"] = [
                {"get": route["get"], "status": 200, **payload, "state": "unchanged"},
                {
                    "get": route["get"] + "?unexpected=1",
                    "status": 422,
                    "body": {"error": "invalid_input"},
                    "state": "unchanged",
                },
            ]
    return {
        "intent": "OWNER_INTENT_RECORDED",
        "ownerReview": owner_path,
        "ownerDecision": owner.strip(),
        "implementationReview": "NOT_ASSERTED",
        "verificationReview": technical_path,
        "common": reference(controller[INTENT], "## Common boundary"),
        "assumptions": trust,
        "operations": descriptions,
        "boundary": boundary,
        "scope": "Examples check the reviewed mathematical rule and type boundaries. Execution tests independently cover wire behavior. No sampled agreement establishes equivalence.",
    }
