"""Static checks of independent expectations and named paths through the public SDK."""

import re
import tomllib

from expectations import PROFILE, TASKS, ordered, strings
from sealed import digest, encode, fields, local, need, parse, pin, pins, text, token


def declaration(app):
    decl = tomllib.loads(text(app["api.toml"]))
    cat = parse(app["policy/catalogue.json"])
    bind = parse(app["policy/bindings.json"])
    need(
        decl["format"] == cat["format"] == 2
        and decl["wire"] == cat["wire"] == cat["profile"] == PROFILE,
        "expected general-v1",
    )
    need(
        set(decl["route"]) | {"openapi"} == cat["properties"].keys() == bind["operations"].keys()
        and cat["properties"]["openapi"] == []
        and bind["operations"]["openapi"]["kind"] == "schema",
        "different declared, bound or schema operations",
    )
    need(bind["invariant"].strip(), "missing invariant")
    token(cat["crateName"])
    permitted = {
        "AGENTS.md",
        "CLAUDE.md",
        "api.toml",
        "policy/catalogue.json",
        "policy/bindings.json",
        "policy/documentation.json",
        "policy/unit.json",
        "specs/Contract.antt",
        "specs/Models.antt",
        "specs/Imports.antt",
        "specs/Preservation.antt",
        "specs/Witnesses.antt",
        "proofs/Lib.antt",
        "tests/caller.rt",
        "state/" + decl.get("state", "EmptyState") + ".rt",
    }
    permitted.update(
        "bodies/" + op + ".rt" for op, row in bind["operations"].items() if row["kind"] == "handler"
    )
    need(
        all(
            k in permitted or k.startswith(("skills/", ".agents/skills/", ".claude/skills/"))
            for k in app
        ),
        "local authority or unbound application file",
    )
    return decl, cat, bind


def change(app, base, criteria, doc, cat, reg, *, supplied):
    mode = TASKS[criteria["task"]]
    edits = sorted(p for p in app.keys() | base.keys() if app.get(p) != base.get(p))
    if supplied:
        need(
            not edits and mode in ("proof", "body", "replay", "safety"),
            "unexpected initial project",
        )
        return [], edits
    if mode == "new":
        need(not base, "new project cannot modify a predecessor")
        return [], edits
    if mode in ("replay", "safety"):
        need(not edits, "reproduction changed a supplied file")
        return [], edits
    if mode in ("proof", "body"):
        need(
            edits and set(edits) <= set(criteria["writable"]) and app.keys() == base.keys(),
            "repair changed protected files or did not edit the requested input",
        )
        return [], edits
    old, previous, before = declaration(base)
    added = sorted(doc["route"].keys() - old["route"].keys())
    need(
        len(added) == 1 and old["route"].keys() <= doc["route"].keys(), "expected one new endpoint"
    )
    need(
        old.get("state") == doc.get("state")
        and old["openapi"] == doc["openapi"]
        and previous["crateName"] == cat["crateName"]
        and reg["invariant"] == before["invariant"],
        "different predecessor state, invariant, schema path or publication",
    )
    for first, second, area in [
        (old, doc, "route"),
        (old, doc, "model"),
        (old, doc, "scalar"),
        (old, doc, "enum"),
        (previous, cat, "properties"),
        (previous, cat, "contracts"),
        (before, reg, "operations"),
    ]:
        for key, value in first.get(area, {}).items():
            need(
                key in second[area] and encode(value) == encode(second[area][key]),
                f"changed predecessor {area}/{key}",
            )
    need(
        set(previous.get("reserved", [])) <= set(cat.get("reserved", [])), "removed protected name"
    )
    units = parse(app["policy/unit.json"])
    for key, expected in parse(base["policy/unit.json"]).items():
        need(set(expected) <= set(units[key]), "previous unit observation was removed")
    for path, raw in base.items():
        need(path in app, "removed predecessor file")
        if path.startswith(("state/", "bodies/")):
            need(app[path] == raw, "altered an existing state or handler")
        if path == "tests/caller.rt":
            need(raw in app[path], "previous test bodies no longer present")
    return added, edits


def anchor(app, record, allowed_files):
    fields(record, "file anchor", "witness")
    path = local(record["file"])
    start = record["anchor"]
    need(
        path in allowed_files
        and path in app
        and type(start) is str
        and start.strip()
        and "\n" not in start,
        "unavailable proof witness",
    )
    source = text(app[path])
    need(source.count(start) == 1, "witness missing or ambiguous")
    return {
        "file": path,
        "anchor": start,
        "line": source.count("\n", 0, source.index(start)) + 1,
        "sha256": digest(app[path]),
    }


def unit_evidence(app, crate, mapping):
    units = parse(app["policy/unit.json"])
    target = f"//app:{crate}_test"
    need(
        set(units) == {target} and digest(app["tests/caller.rt"]) == pin(mapping["unitSha256"]),
        "unreviewed unit assertions or target",
    )
    raw = text(app["tests/caller.rt"])
    names = {}
    for symbol in strings(units[target]):
        module = f"{crate}::witnesses::"
        need(symbol.startswith(module), "unit identity")
        name = token(symbol[len(module) :])
        pattern = r"(?m)^[ \t]*#\[test\]\s*(?:pub\s+)?fn\s+" + re.escape(name) + r"\s*\(\s*\)\s*\{"
        found = list(re.finditer(pattern, raw))
        need(len(found) == 1, "missing reviewed test body")
        after = raw[found[0].end() :].split("#[test]", 1)[0]
        need(re.search(r"\bassert(?:_eq|_ne)?!\s*\(", after), "unit test lacks an assertion")
        names[symbol] = {"line": raw.count("\n", 0, found[0].start()) + 1, "target": target}
    return names


def sources(meta, app, group, cat, bind, checks):
    claims = parse(meta["claims.json"])
    fields(claims, "properties assumptions limitations", "claims")
    strings(claims["limitations"])
    assumptions = {}
    for a in claims["assumptions"]:
        fields(a, "id owner revision scope rationale control", "assumption")
        key = token(a["id"])
        need(
            key not in assumptions and all(type(v) is str and v.strip() for v in a.values()),
            "ambiguous or empty assumption",
        )
        assumptions[key] = a
    need(assumptions, "missing trust assumptions")
    tests = {x["kind"]: k for k, x in group.items() if x["kind"] != "http"}
    allowed = {"reference.json", "claims.json", "mutations.json", "mapping.json", "review.md"}
    seen = set()
    for c in claims["properties"]:
        fields(
            c,
            "operationId propertyId symbol clause scope source anchor explanation proof assumptions tests",
            "claim",
        )
        op, key = token(c["operationId"]), token(c["propertyId"])
        need(
            (op, key) not in seen
            and key in cat["properties"][op]
            and c["symbol"] == f"{cat['crateName']}::{op}",
            "missing, repeated or redirected claim",
        )
        seen.add((op, key))
        need(
            c["proof"] in ("automatic", "proofs/Lib.antt")
            and c["scope"].strip()
            and c["explanation"].strip()
            and c["clause"].strip(),
            "missing proof mapping",
        )
        if c["proof"] != "automatic":
            need(app[c["proof"]].strip(), "empty proof file")
        need(set(strings(c["assumptions"])) <= assumptions.keys(), "unknown claim assumption")
        coverage = set(strings(c["tests"]))
        need(
            coverage <= group.keys() and tests["unit"] in coverage and checks[op] <= coverage,
            "claim missing unit or required HTTP evidence",
        )
        source = local(c["source"])
        need(
            source.startswith("clauses/")
            and source.endswith(".txt")
            and c["anchor"].strip()
            and text(meta[source]).count(c["anchor"]) == 1,
            "independent clause anchor",
        )
        allowed.add(source)
        policy = bind["operations"][op]
        if policy["kind"] == "handler":
            named = [p["id"] for p in policy["clauses"] if key in p["properties"]]
            need(c["clause"] in named, "clause does not protect the requested property")
        else:
            need(c["clause"] == "result", "constant claim must bind the exact result")
    need(
        seen == {(op, key) for op, keys in cat["properties"].items() for key in keys},
        "partial claim roster",
    )
    need(
        allowed == meta.keys() and text(meta["review.md"]).strip(),
        "unreviewed or missing definition",
    )
    for op, binding in bind["operations"].items():
        coverage = set(strings(binding["tests"]))
        need(
            coverage <= group.keys()
            and checks[op] <= coverage
            and set(strings(binding["assumptions"])) <= assumptions.keys(),
            "missing binding tests or assumptions",
        )
    return seen


def controls(raw, claims):
    suite = ordered(parse(raw))
    kinds = [x["kind"] for x in suite.values()]
    need(
        kinds.count("UNCHANGED") == 1
        and any(x in ("SYNTAX", "SEMANTIC", "GUARD", "BINDING") for x in kinds),
        "mutation suite requires an unchanged control and a real isolated edit",
    )
    for row in suite.values():
        kind = row["kind"]
        if kind in ("UNCHANGED", "INFRASTRUCTURE"):
            fields(row, "id kind", "control")
            continue
        fields(row, "id kind edit", "mutant")
        e = row["edit"]
        need(
            kind in ("SYNTAX", "SEMANTIC", "GUARD", "BINDING")
            and (e["operationId"], e["propertyId"]) in claims
            and local(e["path"]).startswith("app/src/")
            and e["path"].endswith(".rt")
            and e["before"]
            and e["before"] != e["after"]
            and not re.search(r"[\n\r]", e["before"] + e["after"]),
            "mutant targets a different definition",
        )
        if kind == "SEMANTIC":
            fields(
                e["goal"],
                "function declaration clause goal offset statement witness facts",
                "semantic failure",
            )
            need(
                e["goal"]["witness"] is not None and strings(e["goal"]["facts"]),
                "missing semantic witness",
            )
        if kind == "SYNTAX":
            need(
                type(e["column"]) is int and e["column"] > 0 and e["message"].strip(),
                "unidentified compiler diagnostic",
            )
    return {name: x["kind"] for name, x in suite.items()}


def validate(app, base, criteria, group, probes, meta, *, supplied=False):
    """Match independently reviewed locations. Only a later strict run can prove them."""
    doc, cat, reg = declaration(app)
    added, edits = change(app, base, criteria, doc, cat, reg, supplied=supplied)
    mapping = parse(meta["mapping.json"])
    fields(mapping, "format sourceFiles unitSha256 initial operations", "source mapping")
    mapped_source = base if TASKS[criteria["task"]] in ("proof", "body") else app
    need(
        mapping["format"] == "proven.judging.map.v1"
        and mapping["sourceFiles"] == pins(mapped_source),
        "different definition snapshot",
    )
    unit = unit_evidence(app, cat["crateName"], mapping)
    witnesses = {"specs/Witnesses.antt"}
    initial = anchor(app, mapping["initial"], witnesses)
    expected = criteria["operations"]
    ops = mapping["operations"]
    need(ops.keys() == expected.keys(), "partial operation review")
    if TASKS[criteria["task"]] == "body":
        need(
            len(ops) == 1
            and criteria["writable"]
            == ["bodies/" + next(iter(ops.values()))["operationId"] + ".rt"],
            "body repair does not target the supplied operation",
        )
    schema = parse(meta["reference.json"])
    need(
        encode(schema) == meta["reference.json"]
        and schema["openapi"] == "3.1.0"
        and schema["x-proven-wire-profile"]["name"] == PROFILE,
        "unexpected independent OpenAPI reference",
    )
    paths = {
        (uri, verb): data for uri, rows in schema["paths"].items() for verb, data in rows.items()
    }
    need(
        paths.keys() == {(v["template"], v["method"].lower()) for v in expected.values()},
        "independent OpenAPI operation set differs",
    )
    documents = {ref: p for ref, p in probes.items() if p["document"]}
    need(
        all(p["target"] == doc["openapi"] for p in documents.values()),
        "schema request path mismatch",
    )
    checks = {"openapi": {k.split(":")[0] for k in documents}}
    records = {}
    used = set()
    for label, definition in expected.items():
        row = ops[label]
        fields(row, "operationId units decisions", "operation review")
        op = token(row["operationId"])
        need(
            op == label and op not in used and op in doc["route"],
            "missing, renamed or duplicate operation",
        )
        used.add(op)
        verb, uri = definition["method"].lower(), definition["template"]
        route = doc["route"][op]
        binding = reg["operations"][op]
        properties = strings(cat["properties"][op])
        reference = paths[(uri, verb)]
        need(
            route[verb] == uri
            and route.get("access", "none") == definition["access"]
            and reference["operationId"] == op
            and reference["x-proven-contract-ids"] == sorted(properties),
            "wrong declaration, access or referenced property",
        )
        need(
            binding["kind"] in ("constant", "handler")
            and set(strings(row["units"])) <= unit.keys(),
            "no reviewed native assertion for this operation",
        )
        need(row["decisions"].keys() == definition["decisions"].keys(), "missing business witness")
        business = {}
        assertions = {}
        for count, ref in definition["decisions"].items():
            candidate = probes[ref]
            status = candidate["status"]
            need(str(status) in reference["responses"], "undocumented decision")
            if status != 200:
                code = candidate["body"]["error"]
                need(code not in business, "unrelated repeated error branch")
                business[code] = status
            if binding["kind"] == "constant":
                need(
                    status == 200 and encode(candidate["body"]) == encode(binding["value"]),
                    "constant conflicts with independent intent",
                )
            assertions[count] = {
                "observation": ref,
                "status": status,
                "witness": anchor(app, row["decisions"][count], witnesses),
            }
        need(
            route.get("errors", {}) == business
            and set(binding.get("errors", {})) == business.keys(),
            "uncovered or missing decision branch",
        )
        checks[op] = {
            k.split(":")[0] for k in [*definition["decisions"].values(), *definition["boundaries"]]
        }
        records[op] = {
            "intent": label,
            "kind": binding["kind"],
            "access": definition["access"],
            "method": verb.upper(),
            "template": uri,
            "properties": sorted(properties),
            "decisions": assertions,
            "units": row["units"],
            "tests": sorted(checks[op]),
        }
    need(used == doc["route"].keys(), "extra operations outside the frozen specification")
    claims = sources(meta, app, group, cat, reg, checks)
    mutations = controls(meta["mutations.json"], claims)
    return {
        "publication": cat["crateName"],
        "initial": initial,
        "operations": records,
        "unit": unit,
        "changes": edits,
        "insertions": added,
        "mutations": mutations,
        "shared": ["U01", "U02", "U03"] + (["U04"] if added else []),
        "typedBoundary": "Independent semantic, witness and full-program review required. HTTP bytes are tested only.",
    }


def preserve_definitions(previous, current, base):
    """Check the old named obligations, independently of generated history U04.

    This cannot establish semantic equality of imported dependencies. The post
    review must trace those imports and the actual program must prove U04.
    """
    need(
        previous and parse(previous["mapping.json"])["sourceFiles"] == pins(base),
        "missing or foreign pre-extension definition",
    )

    def formulas(files):
        values = {}
        catalogue = parse(files["claims.json"])
        for claim in catalogue["properties"]:
            target = claim["anchor"]
            material = text(files[local(claim["source"])])
            key = (claim["operationId"], claim["propertyId"])
            need(
                key not in values and target and material.count(target) == 1,
                "missing or ambiguous prior claim",
            )
            formula = material[material.index(target) :].split("\n\n", 1)[0].rstrip()
            values[key] = (claim["symbol"], claim["clause"], formula, sorted(claim["assumptions"]))
        need(values, "empty claim set")
        return values

    old = formulas(previous)
    new = formulas(current)
    for key, expected in old.items():
        need(new.get(key) == expected, "removed or altered prior clause or assumption")
    earlier = parse(previous["mapping.json"])["operations"]
    later = parse(current["mapping.json"])["operations"]
    for key, row in earlier.items():
        need(
            later[key]["operationId"] == row["operationId"]
            and set(later[key]["decisions"]) == set(row["decisions"])
            and set(row["units"]) <= set(later[key]["units"]),
            "missing predecessor operation, outcome or native observation",
        )
