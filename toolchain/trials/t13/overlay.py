"""Fixed extension metadata and byte projection. No application or generator imports."""

import hashlib
import json
import re

from admission import BODY, MODEL, NOTES, PREDICATE, TERMS, TEST, WITNESSES, inspect, require

PRD = "Proven-PRD.md"
OP = "can_reserve"
ID = "inventory-t13"
PROJECT = "inventory"
BASE = "examples/inventory"
NEW = f"examples/{ID}"
PRIOR = f"{NEW}-prior"
BINDINGS = "policy/bindings.json"
ARCHIVE = "operator/t13-pr/"
PR_FILES = (
    "reviews/inventory-ci.json",
    "checks/inventory-ci.json",
    "checks/inventory.json",
    "claims/inventory.json",
    "clauses/inventory.txt",
    "mutations/inventory.json",
)
RULES = f"reviews/{ID}.json"
CLAIMS = f"claims/{ID}.json"
CLAUSES = f"clauses/{ID}.txt"
CHECKS = f"checks/{ID}.json"
MUTANTS = f"mutations/{ID}.json"
REFERENCE = f"references/{ID}.json"
INTENT = "docs/reviews/intent-v1.md"
INDEPENDENT = "tests/contract/reference/extension.openapi.json"
INPUTS = "toolchain/cli/inputs/"
HERE = "toolchain/trials/t13/"
PINS = {
    PRD: "1eaa0df7502a518ffb4726e3a725693d674fcbe4428fda6334a5b58352ca8fdd",
    INTENT: "c0a42df46bfba8822a9643a3f6794acf6173bed4a673708204d936b312951561",
    INDEPENDENT: "1455725c3421f3f128391d740a784201ce82ddae550d642eb34d6b59ea476577",
    "Proven-Backlog.yaml": "dda30fd5bfdc433f59ff17a74a92f97dd906424c82f220be570f5f895ef415e0",
}
PR_TESTS = {
    "openapi": ["T06"],
    "health": ["T04", "T05", "T07"],
    "get_inventory": ["T03", "T04", "T05", "T08", "T09"],
    "reserve": ["T03", "T04", "T05", "T08", "T09", "T10"],
}
BINDING_TESTS = {
    "openapi": ["standalone_schema"],
    "health": ["standalone_base"],
    "get_inventory": ["standalone_unit", "standalone_base", "standalone_sequence"],
    "reserve": ["standalone_unit", "standalone_base", "standalone_sequence", "standalone_mutation"],
    OP: ["standalone_unit", "standalone_queries", "standalone_sequence"],
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False, ensure_ascii=False) + "\n").encode()


def pins(tree):
    return {k: sha(v) for k, v in sorted(tree.items())}


def load(raw):
    def pairs(items):
        data = dict(items)
        require(len(data) == len(items), "duplicate object field")
        return data

    def reject(s):
        raise ValueError(f"{s} is outside JSON")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject)


def manifest(repo, base):
    require(all(sha(repo[k]) == h for k, h in PINS.items()), "normative or independent input drift")
    original, addition = re.findall(rb"```toml\n(.*?)```", repo[PRD], flags=re.DOTALL)
    require(original == base["api.toml"], "the approved base must have the complete §07 manifest")
    return original + b"\n" + addition


def predecessor(repo, base):
    """Keep the original PR baseline intact. Reindex its SDK copy before adding a route."""
    data = load(base[BINDINGS])
    operations = data["operations"]
    require(
        {k: v.get("tests") for k, v in operations.items()} == PR_TESTS
        and PR_TESTS.keys() == BINDING_TESTS.keys() - {OP},
        "different PR binding tests",
    )
    pr = load(repo[INPUTS + "checks/inventory-ci.json"])["cases"]
    probes = load(repo[HERE + "probes.json"])["cases"]
    require(
        [v["id"] for v in pr] == [f"T{i:02}" for i in range(1, 13)]
        and [v["id"] for v in probes] == [
            "standalone_unit", "standalone_base", "standalone_schema",
            "standalone_queries", "standalone_sequence", "standalone_mutation",
        ]
        and {v["id"] for v in probes} == {test for tests in BINDING_TESTS.values() for test in tests},
        "different PR or standalone roster",
    )
    for name, binding in operations.items():
        binding["tests"] = BINDING_TESTS[name]
    return {**base, BINDINGS: json_bytes(data)}


def policies(base, extra_predicate):
    def policy(name):
        return load(base["policy/" + name + ".json"])

    cat = policy("catalogue")
    bindings = policy("bindings")
    doc = policy("documentation")
    unit = policy("unit")
    require(
        cat["profile"] == "flat-v1"
        and cat["wire"] == "inventory-v1"
        and cat["crateName"] == "inventory"
        and "Eligibility" not in cat["contracts"]
        and set(cat["properties"]) == set(bindings["operations"]) == set(BINDING_TESTS) - {OP}
        and bindings["evidenceOrder"] == ["reserve", "get_inventory", None]
        and "Eligibility" not in doc["examples"]
        and OP not in doc["parameters"],
        "unexpected baseline shape",
    )
    cat["contracts"]["Eligibility"] = "read"
    cat["properties"][OP] = ["V08", "V10", "V11"]
    doc["examples"]["Eligibility"] = {"id": 1, "can_reserve": True}
    doc["parameters"][OP] = {"id": 1, "quantity": 3}
    unit["//app:inventory_test"].append("inventory::witnesses::eligibility")
    bindings["evidenceOrder"][2] = OP
    clauses = [
        {
            "id": "eligible",
            "predicate": "ExpectedEligibility",
            "args": ["s", "id", "quantity", "result"],
            "properties": ["V11"],
        },
        {
            "id": "eligibility_cases",
            "predicate": "EligibilityCases",
            "args": [],
            "properties": ["V11"],
            "consequence": True,
        },
    ]
    if extra_predicate:
        clauses.append(
            {
                "id": "eligibility_agreement",
                "predicate": "EligibilityAgreement",
                "args": [],
                "properties": ["V11"],
                "consequence": True,
            }
        )
    bindings["operations"][OP] = {
        "kind": "handler",
        "decision": "EligibilityResult",
        "success": "Eligible",
        "errors": {"unknown_product": "EligibilityUnknownProduct"},
        "clauses": clauses,
        "assumptions": bindings["operations"]["get_inventory"]["assumptions"],
    }
    # Installed HTTP observations have distinct names. Never credit an SDK
    # probe as T08, T09 or another independent release gate.
    for name, binding in bindings["operations"].items():
        binding["tests"] = BINDING_TESTS[name]
    return {
        f"policy/{name}.json": json_bytes(item)
        for name, item in (("catalogue", cat), ("bindings", bindings), ("documentation", doc), ("unit", unit))
    }


def claims(repo, candidate):
    catalogue = load(repo[INPUTS + "claims/inventory.json"])
    rows = catalogue["properties"]
    for row in rows:
        old = row["source"]
        if old == "clauses/inventory.txt":
            row["source"] = CLAUSES
        else:
            require(old.startswith(BASE + "/"), "unexpected base claim location")
            row["source"] = NEW + old[len(BASE) :]
        row["tests"] = BINDING_TESTS[row["operationId"]]
    reads = {p["propertyId"]: p for p in rows if p["operationId"] == "get_inventory"}
    for property_id in ("V08", "V10"):
        rows.append(dict(reads[property_id], operationId=OP, tests=BINDING_TESTS[OP]))
    explanation = (
        "Every valid known query returns the same ID and true exactly when quantity is at most "
        "the selected stock. Valid unknowns return UnknownProduct. Step preserves both fields "
        "and forbids a commit. The handler also requires the concrete EligibilityCases histories."
    )
    if PREDICATE in candidate:
        explanation += " EligibilityAgreement requires both directions for every admitted input and result."
    rows.append(
        {
            "operationId": OP,
            "propertyId": "V11",
            "symbol": "inventory::can_reserve",
            "clause": "eligible",
            "scope": "Typed eligibility read under ValidStock, ValidId and ValidQuantity. " + explanation,
            "source": NEW + "/specs/Contract.antt",
            "anchor": "abbrev pub ExpectedEligibility :",
            "explanation": explanation,
            "assumptions": reads["V09"]["assumptions"],
            "tests": BINDING_TESTS[OP],
            "proof": "proofs/Lib.antt" if TERMS in candidate else "automatic",
        }
    )
    catalogue["limitations"].append(
        "standalone_* observations are SDK probes. Separate external wire, mutation, timing, "
        "authorship and replay records remain mandatory for the T13 decision."
    )
    return json_bytes(catalogue)


def reviewed(repo, base, candidate, app, share):
    """Return the SDK inspection scope and the complete protected grant supplement."""
    prior = predecessor(repo, base)
    require(
        all(app.get(k) == v for k, v in policies(base, PREDICATE in candidate).items()),
        "different projected policies",
    )
    roster = repo[HERE + "probes.json"]
    rule = {
        "project": PROJECT,
        "profile": "extension",
        "baseline": NEW,
        "publication": "inventory",
        "parents": [PRIOR],
        "added": [OP],
        "reference": REFERENCE,
        "claims": CLAIMS,
        "tests": CHECKS,
        "mutations": MUTANTS,
        "required": [row["key"] for row in load(roster)["cases"]],
        "writable": [],
        "operator": None,
        "b15": False,
    }
    text = repo[INPUTS + "clauses/inventory.txt"]
    at = b"Step s (Call_get_inventory c) o ="
    require(text.count(at) == 1, "ambiguous base Step")
    lines = text.replace(
        at, b"Step s (Call_can_reserve c) o = Edge_can_reserve s c o.effect o.after o.commit\n" + at
    )
    scope = {
        RULES: json_bytes(rule),
        CHECKS: roster,
        CLAIMS: claims(repo, candidate),
        CLAUSES: lines,
        MUTANTS: repo[INPUTS + "mutations/inventory.json"],
        REFERENCE: repo[INDEPENDENT],
        **{f"{NEW}/{k}": data for k, data in app.items()},
        **{f"{PRIOR}/{k}": data for k, data in prior.items()},
    }
    # The SDK accepts only the active application and its single parent.
    # Seal the raw PR inputs separately in the same grant, outside that scope.
    bundle = {**scope, **{ARCHIVE + k: repo[INPUTS + k] for k in PR_FILES}}
    present = {k[len(BASE) + 1 :]: v for k, v in share.items() if k.startswith(BASE + "/")}
    if present:
        require(present == pins(base), "different inventory predecessor in installed SDK")
    else:
        bundle.update({f"{BASE}/{k}": data for k, data in base.items()})
    require(not (bundle.keys() & share.keys()), "SDK supplement collision")
    return scope, bundle


def project(repo, base, candidate):
    """A complete additive projection with exact UTF-8 byte ranges [start, end)."""
    expected = manifest(repo, base)
    inspect(base, expected, candidate)
    optional = PREDICATE in candidate
    policy = policies(base, optional)
    sources = {"B": base, "W": candidate, "O": repo, "metadata": policy, "separator": {"lf": b"\n"}}
    fragments = {k: [("B", k)] for k in base}
    fragments.update({k: [("metadata", k)] for k in policy})
    fragments["api.toml"] = [("W", "api.toml")]
    fragments[BODY] = [("W", BODY)]

    def append(destination, origin, file):
        fragments[destination].extend([("separator", "lf"), (origin, file)])

    append("specs/Contract.antt", "O", HERE + "Expected.antt")
    if optional:
        append("specs/Contract.antt", "W", PREDICATE)
        append("specs/Contract.antt", "O", HERE + "Agreement.antt")
    append("specs/Witnesses.antt", "O", HERE + "Coverage.antt")
    if WITNESSES in candidate:
        append("specs/Witnesses.antt", "W", WITNESSES)
    append("specs/Models.antt", "W", MODEL)
    if TERMS in candidate:
        append("proofs/Lib.antt", "W", TERMS)
    append("tests/caller.rt", "W", TEST)
    output = {}
    ranges = []
    for destination in sorted(fragments):
        data = b""
        for origin, file in fragments[destination]:
            payload = sources[origin][file]
            ranges.append(
                {
                    "origin": origin,
                    "file": file,
                    "sha256": sha(payload),
                    "target": destination,
                    "bytes": [len(data), len(data) + len(payload)],
                    "line": data.count(b"\n") + 1,
                }
            )
            data += payload
        output[destination] = data
    return output, {
        "format": "proven.t13.projection.v1",
        "base": pins(base),
        "candidate": pins(candidate),
        "diff": pins({k: v for k, v in candidate.items() if base.get(k) != v}),
        "app": pins(output),
        "segments": ranges,
        "extraPredicate": optional,
        "notesOnly": [NOTES] if NOTES in candidate else [],
    }


def base_package(repo, base, *, inspect_only):
    """Read-only B. Never use the SDK inspection roster as an acceptance record."""
    key = "inventory-base"
    paths = {k: f"{k}/{key}.json" for k in ("reviews", "checks", "claims", "mutations", "references")}
    document = repo["tests/contract/reference/base.openapi.json"]
    require(
        sha(document) == "0b53bf9808c2cb376309a250346088bd079fe083dc86d26bc50ad4550f1dcf29",
        "different base reference",
    )
    claims_data = load(repo[INPUTS + "claims/inventory.json"])
    if inspect_only:
        cases = [
            row
            for row in load(repo[HERE + "probes.json"])["cases"]
            if row["id"] in {"standalone_unit", "standalone_base", "standalone_schema", "standalone_mutation"}
        ]
        for prop in claims_data["properties"]:
            prop["tests"] = ["standalone_unit", "standalone_base"]
    else:
        cases = load(repo[INPUTS + "checks/inventory.json"])["cases"]
    rule = {
        "project": PROJECT,
        "profile": "base",
        "baseline": BASE,
        "publication": "inventory",
        "reference": paths["references"],
        "claims": paths["claims"],
        "tests": paths["checks"],
        "mutations": paths["mutations"],
        "required": [row["key"] for row in cases],
        "writable": [],
        "operator": None,
        "b15": False,
    }
    return {
        paths["reviews"]: json_bytes(rule),
        paths["checks"]: json_bytes({"cases": cases}),
        paths["claims"]: json_bytes(claims_data),
        "clauses/inventory.txt": repo[INPUTS + "clauses/inventory.txt"],
        paths["mutations"]: repo[INPUTS + "mutations/inventory.json"],
        paths["references"]: document,
        **{f"{BASE}/{k}": data for k, data in base.items()},
    }
