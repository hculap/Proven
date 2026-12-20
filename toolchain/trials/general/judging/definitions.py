"""Assemble explicit review inputs for a separately approved post-submission package."""

import re
from dataclasses import dataclass

import bindings
import reference
from expectations import strings
from sealed import digest, encode, fields, local, need, parse, pins, sub, text, token

WITNESSES = "specs/Witnesses.antt"


@dataclass(frozen=True)
class Subject:
    assignment: dict
    inputs: dict
    app: dict
    criteria: dict
    cases: dict
    probes: dict
    identity: dict

    @property
    def subject_id(self):
        return digest(encode(self.identity))

    @property
    def base(self):
        return sub(self.inputs, "base/")

    @property
    def previous(self):
        return sub(self.inputs, "evidence/predecessor/definitions/")


def changes(before, after):
    return {
        name: {
            "before": digest(before[name]) if name in before else None,
            "after": digest(after[name]) if name in after else None,
        }
        for name in sorted(before.keys() | after.keys())
        if before.get(name) != after.get(name)
    }


def inventory(job):
    """The source is untrusted data. No expected value is selected from these observations."""
    manifest, catalogue, bindings_doc = bindings.declaration(job.app)
    changeset = changes(job.base, job.app)
    lines = {}
    for path, raw in sorted(job.app.items()):
        if path.endswith((".antt", ".rt")):
            code = text(raw).splitlines()
            relevant = [
                i
                for i, line in enumerate(code, 1)
                if re.search(
                    r"^\s*(?:(?:abbrev |unfoldable |opaque )?pub |(?:from|use|mod|fn|import) |\#\[test\])",
                    line,
                )
            ]
            lines[path] = {"lines": len(code), "locations": relevant, "sha256": digest(raw)}
    checks = {
        key: {
            "method": entry["method"],
            "template": entry["template"],
            "access": entry["access"],
            "decisions": entry["decisions"],
            "boundaryCount": len(entry["boundaries"]),
        }
        for key, entry in job.criteria["operations"].items()
    }
    declarations = {
        key: {
            "kind": row["kind"],
            "properties": catalogue["properties"][key],
            "clauses": [
                {"id": c["id"], "predicate": c["predicate"], "properties": c["properties"]}
                for c in row.get("clauses", [])
            ],
        }
        for key, row in bindings_doc["operations"].items()
    }
    return {
        "format": "proven.external.worklist.v1",
        "identity": job.identity,
        "subjectSha256": job.subject_id,
        "grant": None,
        "status": "UNREVIEWED",
        "frozenChecks": checks,
        "additionalFiles": pins(job.previous),
        "untrustedSubmission": {
            "manifest": manifest,
            "operations": declarations,
            "unitRegistrations": parse(job.app["policy/unit.json"]),
            "proofAndSourceFiles": lines,
            "changes": changeset,
            "sourceFiles": pins(job.app),
        },
    }


def declaration_matches(schema, job, author):
    """Cross-check a separately authored schema against the actual public declarations."""
    manifest, catalogue, reg = bindings.declaration(job.app)
    need(
        author["publication"] == catalogue["crateName"]
        and manifest["title"] == schema["title"]
        and manifest["version"] == schema["version"]
        and manifest["openapi"] == "/openapi.json"
        and manifest["route"].keys() == schema["routes"].keys()
        and manifest["model"].keys() == schema["models"].keys(),
        "different API identity, technical endpoint or declaration set",
    )

    def member(value):
        need(type(value) is str, "unexpected optional, list or nested value")
        if value in ("u32", "bool"):
            return reference.scalar(value)
        scalar = manifest["scalar"][value]
        need(scalar["base"] == "u32", "not an unsigned field")
        return reference.scalar([scalar["min"], scalar["max"]])

    def equal(actual, expected):
        need(
            {k: member(v) for k, v in actual.items()}
            == {k: reference.scalar(v) for k, v in expected.items()},
            "different field names, required types or ranges",
        )

    for model, members in schema["models"].items():
        equal(manifest["model"][model], members)
    doc = parse(job.app["policy/documentation.json"])
    need(
        encode(doc.get("examples", {})) == encode(schema["examples"])
        and encode({k: v for k, v in doc.items() if k not in ("examples", "parameters")})
        == encode(schema["wire"]),
        "different documentation or examples",
    )
    need(doc.get("parameters", {}).keys() <= schema["routes"].keys(), "unbound parameter example")
    for op, shape in schema["routes"].items():
        route = manifest["route"][op]
        need(
            route["ok"] == shape["ok"]
            and route.get("body") == shape.get("body")
            and encode(doc.get("parameters", {}).get(op, {})) == encode(shape.get("examples", {}))
            and reg["operations"][op]["kind"] == author["operations"][op]["binding"],
            "different request model, response model, example or operation binding",
        )
        for field in ("path", "query"):
            equal(route.get(field, {}), shape.get(field, {}))


def witness(anchor):
    need(type(anchor) is str and anchor.strip() and "\n" not in anchor, "missing witness anchor")
    return {"file": WITNESSES, "anchor": anchor}


def map_source(job, decision):
    _, catalogue, registry = bindings.declaration(job.app)
    need(catalogue["crateName"] == decision["publication"], "wrong publication")
    operations = {}
    for op in job.criteria["operations"]:
        row = decision["operations"][op]
        fields(row, "binding units decisions claims", "operation input")
        need(
            row["binding"] in {"handler", "constant"}
            and row["binding"] == registry["operations"][op]["kind"],
            "unknown or substituted binding kind",
        )
        names = [
            decision["publication"] + "::witnesses::" + reference.member(symbol)
            for symbol in strings(row["units"])
        ]
        operations[op] = {
            "operationId": op,
            "units": names,
            "decisions": {name: witness(value) for name, value in row["decisions"].items()},
        }
    need(
        {name for row in operations.values() for name in row["units"]}
        == set(parse(job.app["policy/unit.json"])["//app:" + decision["publication"] + "_test"]),
        "each native test must have a reviewed operation",
    )
    return encode(
        {
            "format": "proven.judging.map.v1",
            "sourceFiles": pins(job.app),
            "unitSha256": digest(job.app["tests/caller.rt"]),
            "initial": witness(decision["initial"]),
            "operations": operations,
        }
    )


def external_claim(decision, op, key, item):
    fields(item, "clause source anchor proof explanation", "property expectation")
    source = local(item["source"])
    need(
        re.fullmatch(r"clauses/[A-Za-z0-9_][A-Za-z0-9_.-]*\.txt", source)
        and item["anchor"].strip()
        and "\n" not in item["anchor"]
        and item["explanation"].strip()
        and item["proof"] in ("automatic", "proofs/Lib.antt"),
        "incomplete clause source, explanation or proof role",
    )
    return {
        **item,
        "operationId": op,
        "propertyId": reference.member(key),
        "symbol": decision["publication"] + "::" + op,
        "scope": "Typed inputs and results within the declared invariant. " + item["explanation"],
        "assumptions": ["A01", "A02", "A03", "A04", "A05"],
        "tests": ["response", "quickstart"],
    }


def clauses(job, decision, supplied, common):
    retained = job.previous
    rows = []
    named = {}
    allowed = {}
    if job.assignment["mode"] == "extension":
        need(retained, "missing independent predecessor definitions")
        old = parse(retained["claims.json"])
        for field in ("assumptions", "limitations"):
            need(old[field] == common[field], "changed predecessor assumptions or limitations")
        allowed.update({k: v for k, v in retained.items() if k.startswith("clauses/")})
        for row in old["properties"]:
            op = row["operationId"]
            need(decision["operations"][op]["claims"] == "preserve", "predecessor claim override")
            named.setdefault(op, {})[row["propertyId"]] = row
            rows.append(row)
    for op, item in sorted(decision["operations"].items()):
        if op in named:
            continue
        proposed = item["claims"]
        need(type(proposed) is dict and proposed, "missing external claims")
        named[op] = {}
        for key, data in sorted(proposed.items()):
            row = external_claim(decision, op, key, data)
            rows.append(row)
            named[op][key] = row
    for name in sorted({row["source"] for row in rows} - allowed.keys()):
        allowed[name] = supplied[name]
    return (
        allowed,
        named,
        encode(
            {
                "properties": rows,
                "assumptions": common["assumptions"],
                "limitations": common["limitations"],
            }
        ),
    )


def check_constant(formula, predicate, expected, model):
    """Compare the independently written declaration, value and field types."""
    header = rf"abbrev pub {re.escape(predicate)} : {re.escape(model)}"
    definition = rf"{re.escape(predicate)} = record \{{ ([^{{}}]*) \}}"
    declaration = re.fullmatch(header + "\n" + definition, formula)
    need(declaration is not None, "constant declaration differs from the declared result type")
    values = {}
    assignments = declaration[1].split(";")
    need(not assignments[-1].strip(), "unterminated constant field")
    for field in assignments[:-1]:
        name, value = (part.strip() for part in field.split("="))
        need(
            name not in values and re.fullmatch("true|false|0|[1-9][0-9]*", value),
            "ambiguous or unsupported constant field",
        )
        values[reference.member(name)] = parse(value.encode())
    need(encode(values) == encode(expected), "different constant value or field type")


def check_formulas(job, records, definitions):
    """Check independent text against the named predicate. No equality claim about its meaning."""
    manifest, _, registry = bindings.declaration(job.app)
    links = []
    for op, items in records.items():
        binding = registry["operations"][op]
        for prop, row in items.items():
            value = text(definitions[row["source"]])
            anchor = row["anchor"]
            need(value.count(anchor) == 1, "missing or repeated external definition")
            offset = value.index(anchor)
            need(offset == 0 or value[offset - 1] == "\n", "definition must start at column one")
            formula = value[offset:].split("\n\n", 1)[0].rstrip()
            if binding["kind"] == "handler":
                (entry,) = (
                    item
                    for item in binding["clauses"]
                    if item["id"] == row["clause"] and prop in item["properties"]
                )
                predicate = entry["predicate"]
                module = text(job.app["specs/Contract.antt"])
                need(
                    module.count(formula) == 1,
                    "independent formula absent or ambiguous in contract",
                )
                pos = module.index(formula)
                need(
                    (not pos or module[pos - 1] == "\n")
                    and module[pos:].split("\n\n", 1)[0].rstrip() == formula,
                    "definition is a fragment of a different declaration",
                )
            else:
                predicate = "g7-fixed-" + op
                check_constant(formula, predicate, binding["value"], manifest["route"][op]["ok"])
            need(
                re.search(
                    r"(?m)^(?:(?:abbrev|unfoldable|opaque)\s+)?pub\s+"
                    + re.escape(predicate)
                    + r"\s*:",
                    formula,
                )
                and "\n" in formula
                and "=" in formula,
                "unrelated predicate, declaration or incomplete formula",
            )
            links.append(
                {
                    "operation": op,
                    "property": prop,
                    "source": row["source"],
                    "clauseSha256": digest(formula.encode()),
                    "proof": row["proof"],
                }
            )
    return links


def review_text(job, decision, external_pin, notes, links):
    need(text(notes).strip(), "a separate semantic review memo is required")
    evidence = {
        "author": token(decision["author"]),
        "subjectSha256": job.subject_id,
        "inputSha256": external_pin,
        "identity": job.identity,
        "changed": changes(job.base, job.app),
        "protectedClauses": links,
    }
    return (
        "# External definition proposal\n\n"
        "The technical reviewers must inspect the original and final sources, imports, "
        "witnesses, unit assertions and every changed dependency. Check all bindings "
        "against the verified program. Source matching alone cannot establish equivalence "
        "or reachability. HTTP behavior remains tested. This file contains no vote or grant.\n\n"
        "## Author's notes\n\n" + text(notes).rstrip() + "\n\n"
        "## Subject and checked locations\n\n"
        "```json\n" + text(encode(evidence)) + "```\n"
    ).encode()


def assemble(job, supplied, external_pin):
    """Package external records. Never emit reviewer votes or grant execution permission."""
    need(digest(encode(pins(supplied))) == external_pin, "external input digest differs")
    common = reference.sources(job.inputs)
    decision = parse(supplied["expectations.json"])
    fields(
        decision,
        "format author subjectSha256 publication operations initial schema mutation",
        "external expectations",
    )
    need(
        decision["format"] == "proven.external.expectations.v1"
        and token(decision["author"])
        and decision["subjectSha256"] == job.subject_id
        and reference.member(decision["publication"])
        and decision["operations"].keys() == job.criteria["operations"].keys(),
        "external input was prepared for another subject",
    )
    used = {"expectations.json", "notes.md"}
    definitions, named, claims = clauses(job, decision, supplied, common)
    used.update(k for k in definitions if k not in job.previous)
    mutation = decision["mutation"]
    if mutation == "independent":
        used.add("mutations.json")
        mutants = supplied["mutations.json"]
    else:
        selected = {
            op: {"claims": values, "binding": decision["operations"][op]["binding"]}
            for op, values in named.items()
        }
        mutants = reference.syntax_control(common, mutation, selected)
    schema = decision["schema"]
    if schema == "independent":
        used.add("reference.json")
        reference_bytes = supplied["reference.json"]
    else:
        reference_bytes = reference.document_data(schema, job.criteria, job.probes, named, common)
        declaration_matches(schema, job, decision)
    need(used == supplied.keys(), "missing or unreferenced external inputs")
    reference.check_document(job.criteria["task"], reference_bytes)
    mapping = map_source(job, decision)
    links = check_formulas(job, named, definitions)
    definitions.update(
        {
            "reference.json": reference_bytes,
            "mapping.json": mapping,
            "claims.json": claims,
            "mutations.json": mutants,
            "review.md": review_text(job, decision, external_pin, supplied["notes.md"], links),
        }
    )
    if job.previous:
        bindings.preserve_definitions(job.previous, definitions, job.base)
    summary = bindings.validate(job.app, job.base, job.criteria, job.cases, job.probes, definitions)
    return definitions, summary
