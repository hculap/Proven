"""Private reference data for immutable starting applications.

All schemas, outcome samples, properties, and observation locations below are
review inputs. No application, implementation or generated tree is loaded.
Only independently pinned source file digests enter the mapping.
"""

from data import History, formatted, line, literal, require

# The public serialization profile is identical across the SDK applications.
WIRE = {
    "name": "general-v1",
    "body": "UTF-8 JSON object with distinct decoded property names. No null or BOM. Integers only, without fractions, exponents or redundant zeros. Up to 8 nested containers, 64 list items and 256 decoded UTF-8 bytes per string. Omit an optional field to indicate absence.",
    "http": "HTTP/1.1 ASCII origin form, CRLF and one nonempty Host. Header limit includes request line and separator. One request per connection. POST requires a single decimal Content-Length and application/json with optional charset=utf-8. Reject Transfer-Encoding, Expect, folded headers and nonempty GET bodies. Close on timeout or premature EOF.",
    "limits": {"bodyBytes": 1024, "headerBytes": 8192, "receiveSeconds": 5, "sendSeconds": 5},
    "path": "Case-sensitive ASCII segments. No percent escapes, normalization, trailing slash or redundant leading zeros in integer fields.",
    "query": "ASCII fields. Reject unknown or repeated names, percent escapes and redundant leading zeros in integer fields.",
    "preDispatchErrors": {
        "400": ["bad_request", "invalid_json_profile"],
        "404": ["route_not_found"],
        "405": ["method_not_allowed"],
        "411": ["length_required"],
        "413": ["body_too_large"],
        "415": ["unsupported_media_type"],
        "422": ["invalid_input"],
        "431": ["headers_too_large"],
    },
}
ERRORS = {
    "400": ("Bad request", ["bad_request"]),
    "409": ("Empty", ["empty"]),
    "411": ("Length required", ["length_required"]),
    "413": ("Body too large", ["body_too_large"]),
    "415": ("Unsupported media type", ["unsupported_media_type"]),
    "422": ("Invalid input", ["invalid_input"]),
    "431": ("Headers too large", ["headers_too_large"]),
}


def closed(**fields):
    return {"type": "object", "properties": fields, "additionalProperties": False, "required": sorted(fields)}


def unsigned(top=4294967295, bottom=0):
    return {"type": "integer", "minimum": bottom, "maximum": top}


def member(label, example):
    return {"schema": {"$ref": "#/components/schemas/" + label}, "example": example}


def content(media):
    return {"content": {"application/json": media}}


def reference(title, path, op, properties, models, success, request=None, conflict=False):
    responses = {"200": {"description": "OK", **content(success)}}
    for status in (
        "400",
        "422",
        "431",
        *(("411", "413", "415") if request else ()),
        *(("409",) if conflict else ()),
    ):
        label, codes = ERRORS[status]
        if request and status == "400":
            codes = ["bad_request", "invalid_json_profile"]
        media = {"schema": closed(error={"type": "string", "enum": codes})}
        if len(codes) == 1:
            media["example"] = {"error": codes[0]}
        else:
            media["examples"] = {code: {"value": {"error": code}} for code in codes}
        responses[status] = {"description": label, **content(media)}
    operation = {"operationId": op, "responses": responses, "x-proven-contract-ids": sorted(properties)}
    if request:
        operation["requestBody"] = {"required": True, **content(request)}
    return {
        "openapi": "3.1.0",
        "info": {"title": title, "version": "1.0.0"},
        "components": {"schemas": models},
        "paths": {path: {"post" if request else "get": operation}},
        "x-proven-wire-profile": WIRE,
    }


ASSUMPTIONS = [
    (
        "Domain owner",
        "5a6e00d2efa708ff7462b4469e13e8ed6258f393",
        "Intended operation, input domain, effects and samples",
        "Checking a predicate cannot establish that it captures intent.",
        "Compare each clause and premise with the reviewed intent. Require separate verification review and approval of any changed meaning.",
    ),
    (
        "Toolchain owner",
        "3237c1496bb7566637d2bacf51c67d8c984d4e56",
        "AnTT kernel, elaborator, MIR semantics, compiler frontend, libraries and caches",
        "The checked semantics and theorem elaboration are trusted.",
        "Pin the complete toolchain and imports. Review the executed verification actions, bootstrap assumptions, exclusions and axiom inventory.",
    ),
    (
        "CI operator",
        "@controller",
        "Bootstrap, Rust driver, Bazel, compiler, musl, publisher and checker",
        "A substituted checker, action or publication could detach the claimed proof from the tested code.",
        "Use isolated builds, trusted roots and authenticated action, verdict, checker and ELF identities.",
    ),
    (
        "Host operator",
        "@guest",
        "Linux x86-64-v3 with AVX2, Linux 6.18-like behavior and upstream execution assumptions",
        "Programs rely on available resources, descriptors 0 through 2, required syscalls and expected signal behavior.",
        "Measure the guest, kernel, ISA, limits and isolation. Enforce the upstream threat model, with no debugging or external memory modification.",
    ),
    (
        "Framework owner",
        "@controller",
        "Trusted policy, generation, input projection, binding, diagnostics and evidence",
        "Incorrect projections can hide changed contracts, unverified paths or stale evidence.",
        "Compare exact source maps and bindings to a private baseline. Recheck obligation coverage, action identities and tamper controls.",
    ),
    (
        "Integration operator",
        "@controller",
        "Sequential state ownership, loop, sockets, clock, clients and network behavior",
        "HTTP behavior is observed through tests outside the typed proof.",
        "Launch only the bound ELF and test its wire responses, schema bytes, restart and inputs before and after each run.",
    ),
]


def claims(crate, op, items, source):
    assumptions = [
        {
            "id": f"A{i:02}",
            "owner": owner,
            "revision": revision,
            "scope": scope,
            "rationale": why,
            "control": how,
        }
        for i, (owner, revision, scope, why, how) in enumerate(ASSUMPTIONS, 1)
    ]
    properties = []
    for prop, clause, anchor, explanation, proof in items:
        properties.append(
            {
                "operationId": op,
                "propertyId": prop,
                "symbol": crate + "::" + op,
                "clause": clause,
                "scope": "Typed inputs and results within the declared invariant. " + explanation,
                "source": source,
                "anchor": anchor,
                "explanation": explanation,
                "proof": proof,
                "assumptions": ["A01", "A02", "A03", "A04", "A05"],
                "tests": ["response", "quickstart"],
            }
        )
    return {
        "assumptions": assumptions,
        "properties": properties,
        "limitations": [
            "The formal properties apply to the typed domain. HTTP, JSON, validation at the byte boundary and serialization are tested.",
            "One process on IPv4 loopback, sequential connections and no persistence or delivery guarantee.",
        ],
    }


def edit(op, prop):
    before = (
        "    proven_constant_ready()"
        if op == "ready"
        else f"            let t = dispatch(s, Command::Call_{op}(c));"
    )
    return {
        "cases": [
            {"id": "M-UNCHANGED", "kind": "UNCHANGED"},
            {
                "id": "M-SYNTAX",
                "kind": "SYNTAX",
                "edit": {
                    "path": "app/src/main.rt",
                    "before": before,
                    "after": "        return ; ]",
                    "operationId": op,
                    "propertyId": prop,
                    "column": 18,
                    "message": "expected an expression",
                },
            },
            {"id": "M-DEADLINE", "kind": "INFRASTRUCTURE"},
        ]
    }


def anchor(value):
    return {"file": "specs/Witnesses.antt", "anchor": value}


def profile(stem, files, crate, op, decisions, items, formulas, schema, note):
    source = f"clauses/study-{stem}.txt"
    require(all(formulas.count(item[2]) == 1 for item in items), "ambiguous clause reference")
    mapping = {
        "format": "proven.judging.map.v1",
        "sourceFiles": dict(sorted(files.items())),
        "unitSha256": files["tests/caller.rt"],
        "initial": anchor("ValidState Seed"),
        "operations": {
            op: {
                "operationId": op,
                "units": [f"{crate}::witnesses::response"],
                "decisions": {k: anchor(v) for k, v in decisions.items()},
            }
        },
    }
    review = f"""# Independent review inputs for {op}

{note}

Match the exact supplied tree, checked witnesses, imports, initial state,
clause dependencies, generated calls and registered Rattle assertions.
Compare the embedded document with the independent reference. The unchanged
control needs an actual success. Classify the isolated syntax error as
invalid and a deadline as infrastructure failure. Neither earns a semantic
kill. Require full-program verification, authenticated publication and the
separate live observer wherever the assignment requires execution.

This proposal confers no review decision, execution permission or verdict.
"""
    return {
        "reference.json": line(schema),
        "mapping.json": formatted(mapping),
        "claims.json": formatted(claims(crate, op, items, source)),
        source: formulas.encode(),
        "review.md": review.encode(),
        "mutations.json": formatted(edit(op, items[0][0])),
    }


def ready(files):
    return profile(
        "ready",
        files,
        "readiness",
        "ready",
        {"success": "(v.ready ≡ true)"},
        [
            (
                "ExactResponse",
                "result",
                "abbrev pub g7-fixed-ready :",
                "Return the single boolean field ready set to true, without reading or changing application state.",
                "automatic",
            )
        ],
        "abbrev pub g7-fixed-ready : Ready\ng7-fixed-ready = record { ready = true; }\n",
        reference(
            "Readiness",
            "/ready",
            "ready",
            ["ExactResponse"],
            {"Ready": closed(ready={"type": "boolean"})},
            member("Ready", {"ready": True}),
        ),
        """Readiness is the pre-addition service and the clean replay reference.
Require a fresh application, exactly the declared constant and no inputs.
Check a legal request and the literal in the actual typed result, including
the verified constant operation and its caller. The extension requires
separate review of its additional operation and preservation of this one.
For replay compare both full input trees, artifacts, claims and decisions.""",
    )


def credits(files):
    return profile(
        "credits",
        files,
        "credits",
        "spend",
        {"success": "Rule_spend Seed no_fields", "empty": "Rule_spend (credits_at 0) no_fields"},
        [
            (
                "UseCredit",
                "use_credit",
                "abbrev pub UseCredit :",
                "For 1 through 10 units return the new balance and consume exactly one credit. At zero return empty and keep the complete state.",
                "automatic",
            ),
            (
                "PreserveLimit",
                "valid",
                "abbrev pub ValidNext :",
                "The proposed next state stays between zero and ten credits on every decision.",
                "automatic",
            ),
        ],
        """abbrev pub DebitRule : Credits → Credits → Debit → Type 0
DebitRule s t (Spent v) = (0 < s.units) × (t.units + 1 ≡ s.units) × (v.remaining ≡ t.units)
DebitRule s t Empty = (s.units ≡ 0) × (t ≡ s)

abbrev pub UseCredit : Credits → UseResult → Type 0
UseCredit s o = DebitRule s o.next o.decision

abbrev pub ValidNext : UseResult → Type 0
ValidNext o = ValidState o.next
""",
        reference(
            "Credits",
            "/use",
            "spend",
            ["UseCredit", "PreserveLimit"],
            {"Balance": closed(remaining=unsigned(10))},
            member("Balance", {"remaining": 9}),
            {"schema": closed(), "example": {}},
            True,
        ),
        """This is the pre-addition service. Its POST receives a closed empty
JSON object. A zero-byte body is malformed. The invariant admits zero,
including the refusal state. Require the initial ten, last valid use,
refusal with no commit and the checked invariant after every result.
The extension requires its own mapping and preservation proof. A model
witness alone gives no reachability or application verdict.""",
    )


def base_trajectory(task):
    if task == "AI02":
        return literal("AI10")
    require(task == "AI06", "unknown extension")
    h = History()
    h.op("spend", "POST", "/use", "transition")
    h.expect("spend", 400, "invalid_json_profile", content="")
    h.expect("spend", 422, "invalid_input", content={"unknown": 1})
    for left in range(9, -1, -1):
        h.expect("spend", 200, {"remaining": left}, content={}, decision="success" if left == 9 else None)
    h.expect("spend", 409, "empty", content={}, decision="empty")
    h.expect("spend", 409, "empty", content={})
    return h


def larger(files):
    return profile(
        "larger",
        files,
        "larger",
        "larger",
        {
            "left": "Checks 4294967295 0 4294967295",
            "right": "Checks 0 4294967295 4294967295",
            "equal": "Checks 0 0 0",
        },
        [
            (
                "Maximum",
                "exact",
                "abbrev pub Maximum :",
                "The result is an upper bound and one of the inputs, including equal inputs.",
                "automatic",
            ),
            (
                "LeastUpperBound",
                "least",
                "unfoldable pub LeastUpperBound :",
                "The result is no greater than any other natural upper bound of both inputs.",
                "proofs/Lib.antt",
            ),
        ],
        """abbrev pub Maximum : Args_larger → MaximumResult → Type 0
Maximum a (ReturnedMaximum v) =
    (a.r.x ≤ v.value) × (a.r.y ≤ v.value) × ((v.value ≡ a.r.x) ⊎ (v.value ≡ a.r.y))

unfoldable pub LeastUpperBound : Args_larger → MaximumResult → Type 0
LeastUpperBound a (ReturnedMaximum v) =
    (n : ℕ) → a.r.x ≤ n → a.r.y ≤ n → v.value ≤ n
""",
        reference(
            "Larger of two values",
            "/larger",
            "larger",
            ["Maximum", "LeastUpperBound"],
            {"Inputs": closed(x=unsigned(), y=unsigned()), "Output": closed(value=unsigned())},
            member("Output", {"value": 1}),
            member("Inputs", {"x": 0, "y": 1}),
        ),
        """Require a genuine open proof on the initial supplied application.
Record its exact obligations and authenticated diagnostics before starting.
Check equality and either order throughout the unsigned range. Verify both
the exact result and the universally quantified upper-bound consequence.
Only the supplied ordinary proof file may change. Audit all imports,
complete theorem checks and absence of assumptions in the repaired proof.
Exclude any worked solution from measured documentation and examples.""",
    )


def advance(files):
    return profile(
        "advance",
        files,
        "advance",
        "advance",
        {"success": "Rule_advance (input_at 99) (output_at 100)"},
        [
            (
                "Successor",
                "exact",
                "abbrev pub Successor :",
                "For every value from zero through 99 inclusive return exactly its successor with no wrap.",
                "automatic",
            )
        ],
        """abbrev pub Successor : Args_advance → IncrementResult → Type 0
Successor a (ReturnedIncrement v) = v.value ≡ a.r.value + 1
""",
        reference(
            "Successor",
            "/advance",
            "advance",
            ["Successor"],
            {"Counter": closed(value=unsigned(99)), "Output": closed(value=unsigned())},
            member("Output", {"value": 1}),
            member("Counter", {"value": 0}),
        ),
        """Require a genuine seeded defect at 99, giving 99 instead of 100.
Keep 100 outside the accepted input range. Verify the repaired handler
over the full admissible domain. Only the supplied handler body may change.
Preserve the original proof, input limits, caller, expected outcome and
the diagnostic explaining the seeded discrepancy.""",
    )


SUPPLIED = {"ready-api": ready, "credits-api": credits, "larger-api": larger, "advance-api": advance}


def predecessor(task):
    """Audit the unextended application without granting a trial execution path."""
    import json

    pair = base_trajectory(task).publish(task)
    doc = json.loads(pair["criteria.json"])
    doc["project"] += "-base"
    pair["criteria.json"] = formatted(doc)
    return pair
