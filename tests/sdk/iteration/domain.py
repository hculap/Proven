"""Independent LAT02–04 expectations from the approved iteration intent."""

import tomllib

from probes import require
from subjects import PROOF, direct, encode, identity, read

INTENT = "eb441ca4ed4082e11fff135cb74db7e709b9549686015e62fda72d87a6cf273f"
# SHA-256 over each reviewed source tree's canonical path-to-file-hash map.
# The separate proof-hole input is derived and checked by fixtures.split_proof.
REVIEWED = {
    "baseline": "b9455260d78bfd26cfd88d2603f2cf1036bfb245affe38333d4219eb68db8399",
    "edited": "25b9f4e93bf0cc1d1e52669f6f37c2317b05162b3680825512ff37f0954645a8",
    "repair": "0cf8b815760149c978d279323807c0f7c68943aa4b221a59d20126f94d18564e",
}
REFERENCE = "27a247d5900c9e0fc77be512ffde317eba7ff0afada431b6a921445b3675bfad"
ASSUMPTIONS = ["A01", "A02", "A03", "A04", "A05", "A06"]
LIMIT = {"baseline": 4, "edited": 6, "broken": 8, "repair": 8}
FIRST = {"baseline": 5, "edited": 5, "repair": 7}
TEMPLATE = "/admit/{units}"
HANDLER = "bodies/admit.rt"
CONTRACT = "specs/Contract.antt"
EXAMPLES = "specs/Witnesses.antt"
INVALID = (
    "0",
    "101",
    "4294967296",
    "9" * 100,
    "01",
    "+1",
    "-1",
    "1.0",
    "1e0",
    "one",
    "%31",
)
UNROUTED = ("/admit", "/admit/", "/admit/1/", "/Admit/1")
METHOD = "POST /admit/1"
FRAMING = "GET /admit/1 with body"


def probes(view):
    """The timed request has a matching negative on the preceding live image."""
    require(view in FIRST, "broken or unknown view cannot serve requests")
    first = FIRST[view]
    numbers = [first, *[n for n in range(1, 101) if n != first]]
    return [
        *[(f"/admit/{n}", 200, {"allowed": n <= LIMIT[view]}) for n in numbers],
        *[("/admit/" + n, 422, {"error": "invalid_input"}) for n in INVALID],
        ("/admit/1?unexpected=1", 422, {"error": "invalid_input"}),
        *[(p, 404, {"error": "route_not_found"}) for p in UNROUTED],
        (METHOD, 405, {"error": "method_not_allowed"}),
        (FRAMING, 400, {"error": "bad_request"}),
    ]


def special_request(label, port):
    require(label in (METHOD, FRAMING), "unknown transport control")
    method = "POST" if label == METHOD else "GET"
    return (
        f"{method} /admit/1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        "Connection: close\r\nContent-Type: application/json\r\n"
        "Content-Length: 2\r\n\r\n{}"
    ).encode()


def declaration(api, catalogue, policy, claims, source):
    require(
        api["format"] == 2
        and api["wire"] == "general-v1"
        and api["openapi"] == "/openapi.json"
        and "state" not in api
        and set(api["route"]) == {"admit"},
        "unexpected API or state",
    )
    route = api["route"]["admit"]
    require(
        set(route) - {"contract"} == {"get", "path", "access", "ok"}
        and route["access"] == "none"
        and route["get"] == TEMPLATE
        and set(route["path"]) == {"units"}
        and encode(api["scalar"][route["path"]["units"]])
        == encode({"base": "u32", "min": 1, "max": 100})
        and api["model"][route["ok"]] == {"allowed": "bool"},
        "additional input, altered domain, method or response",
    )
    require(
        catalogue["wire"] == catalogue["profile"] == "general-v1"
        and catalogue["format"] == 2
        and catalogue["crateName"] == "admission"
        and catalogue["properties"] == {"admit": ["WithinLimit"], "openapi": []}
        and (
            "contract" not in route
            or catalogue["contracts"][route["contract"]] == "none"
        )
        and set(policy["operations"]) == {"admit", "openapi"}
        and policy["evidenceOrder"] == ["admit"]
        and policy["operations"]["openapi"]["kind"] == "schema",
        "different approved property, state access or route roster",
    )
    handler = policy["operations"]["admit"]
    require(
        handler["kind"] == "handler"
        and handler["decision"] == "GateResult"
        and handler["success"] == "Decided"
        and not handler.get("errors")
        and not handler.get("outcome")
        and len(handler["clauses"]) == 1
        and len(claims) == 1,
        "not one reviewed handler and claim",
    )
    clause = handler["clauses"][0]
    claim = claims[0]
    require(
        claim["operationId"] == "admit"
        and claim["propertyId"] == "WithinLimit"
        and claim["symbol"] == "admission::admit"
        and claim["clause"] == clause["id"] == "limit"
        and claim["anchor"] == "abbrev pub Within :"
        and claim["source"] == source
        and all(claim[k] for k in ("scope", "explanation", "proof"))
        and claim["assumptions"] == handler["assumptions"] == ASSUMPTIONS
        and policy["operations"]["openapi"]["assumptions"] == ASSUMPTIONS[1:]
        and clause["args"] == ["a", "result"]
        and clause["properties"] == ["WithinLimit"]
        and not clause.get("consequence")
        and clause["predicate"] == "Within"
        and handler["tests"] == claim["tests"] == ["response", "iteration"]
        and policy["operations"]["openapi"]["tests"] == ["iteration"],
        "property does not bind the operation, input, result and tests",
    )


def reference(doc):
    """Require the numeric domain and exact JSON response independently of byte pins."""

    def resolve(schema):
        if "$ref" in schema:
            path = schema["$ref"].split("/")
            require(
                path[:-1] == ["#", "components", "schemas"] and set(schema) == {"$ref"},
                "indirect or extended schema",
            )
            schema = doc["components"]["schemas"][path[-1]]
        require("$ref" not in schema, "chained schema reference")
        return schema

    require(
        doc["openapi"] == "3.1.0"
        and set(doc["paths"]) == {TEMPLATE}
        and set(doc["paths"][TEMPLATE]) == {"get"},
        "unrelated API paths",
    )
    operation = doc["paths"][TEMPLATE]["get"]
    require(
        operation["operationId"] == "admit"
        and operation["x-proven-contract-ids"] == ["WithinLimit"]
        and len(operation["parameters"]) == 1
        and "requestBody" not in operation
        and set(operation["responses"]) == {"200", "400", "422", "431"},
        "different operation, property, parameters or outcomes",
    )
    field = operation["parameters"][0]
    scalar = resolve(field["schema"])
    require(
        field["in"] == "path"
        and field["name"] == "units"
        and field["required"] is True
        and field["example"] == 1
        and type(field["example"]) is int
        and scalar["type"] == "integer"
        and type(scalar["minimum"]) is int
        and scalar["minimum"] == 1
        and type(scalar["maximum"]) is int
        and scalar["maximum"] == 100,
        "different documented numeric domain",
    )
    response = resolve(
        operation["responses"]["200"]["content"]["application/json"]["schema"]
    )
    require(
        response["type"] == "object"
        and encode(
            operation["responses"]["200"]["content"]["application/json"]["example"]
        )
        == encode({"allowed": True})
        and response["additionalProperties"] is False
        and response["required"] == ["allowed"]
        and set(response["properties"]) == {"allowed"}
        and resolve(response["properties"]["allowed"])["type"] == "boolean",
        "wrong success value or open response object",
    )


def check_roster(doc, version):
    """The embedded tests are a small independent subset of the live checks."""
    lookup = {path: (status, value) for path, status, value in probes(version)}
    rows = []
    for units in (
        "1",
        "3",
        "4",
        "5",
        "6",
        "7",
        "8",
        "9",
        "100",
        "0",
        "101",
        "-1",
        "01",
        "4294967296",
    ):
        path = "/admit/" + units
        status, value = lookup[path]
        rows.append(
            {
                "method": "GET",
                "target": path,
                "status": status,
                "body": value,
                "document": False,
            }
        )
    rows.append(
        {"method": "GET", "target": "/openapi.json", "status": 200, "document": True}
    )
    expected = {
        "cases": [
            {"id": "response", "kind": "unit", "key": 1001},
            {"id": "iteration", "kind": "http", "key": 1002, "probes": rows},
            {"id": "mutation", "kind": "mutation", "key": 1003},
        ]
    }
    require(encode(doc) == encode(expected), "mismatched SDK checks or discriminator")


def validate_changes(fixture):
    require(
        fixture.name == fixture.publication == "admission",
        "different iteration application",
    )
    sources = fixture.sources
    require(
        {k: identity(sources[k]) for k in REVIEWED} == REVIEWED
        and len({encode(s) for s in sources.values()}) == 4
        and sources["broken"] == {**sources["repair"], PROOF: sources["broken"][PROOF]},
        "repeated or unreviewed domain source",
    )
    for view, files in sources.items():
        version = "repair" if view == "broken" else view
        name = f"iteration-{version}.json"
        rule = fixture.rules[view]
        source = f"validation/iteration/{version}/{CONTRACT}"
        require(
            rule["claims"] == f"claims/{name}"
            and rule["tests"] == f"checks/{name}"
            and rule["mutations"] == f"mutations/{name}"
            and rule.get("approvedEdits", [])
            == ([{PROOF: sources["broken"][PROOF]}] if version == "repair" else [])
            and rule["reference"] == f"references/{name}"
            and fixture.bundle[rule["reference"]] == REFERENCE
            and fixture.bundle[source] == files[CONTRACT],
            "cross-view claim, tests, reference or reviewed source",
        )
        base = fixture.root / view
        declaration(
            tomllib.loads(direct(base, "api.toml").read_text()),
            read(direct(base, "policy/catalogue.json")),
            read(direct(base, "policy/bindings.json")),
            fixture.claims[view],
            source,
        )
        claim = fixture.claims[view][0]
        require(
            claim["proof"] == "automatic"
            and claim["scope"]
            == "Typed admission decision. No state is read or changed."
            and claim["explanation"]
            == f"On a typed input from 1 through 100 inclusive, allowed is true exactly when units is at most {LIMIT[view]}.",
            "different protected claim or advertised threshold",
        )
        check_roster(fixture.document(rule["tests"]), version)
        reference(fixture.document(rule["reference"]))
        require(
            direct(base, CONTRACT)
            .read_text()
            .splitlines()
            .count(f"Threshold = {LIMIT[view]}")
            == 1,
            "wrong approved limit",
        )
    for previous, current in (("baseline", "edited"), ("edited", "repair")):
        changed = {
            k for k in sources[previous] if sources[previous][k] != sources[current][k]
        }
        require(
            changed == {HANDLER, CONTRACT, EXAMPLES, "tests/caller.rt"},
            "expected synchronized business-code, dependency, witness and unit changes",
        )
