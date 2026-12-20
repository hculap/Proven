"""Static provenance, route binding and dependency checks.

Read the application's syntax as data. The lexical graph intentionally
over-approximates dependencies. File equality authenticates an unchanged
closure. Changed or unparsed terms require review, never a proof claim.
"""

from __future__ import annotations

import re
import tomllib

from authority import INPUTS, compact, digest, key, object_at, require

SPEC = "app/specs/Lib.antt"
MAIN = "app/src/main.rt"
G7 = "app/specs/G7Declaration.antt"
TYPED = "tools/proven/src/generation/typed.rs"
# Historical exporters omitted the handler proofs and test module. Decide
# which format to verify from the measured generator, never from row presence.
ORIGINAL_TYPED = "ddcc595e8b25d5919a83ea0b8e707d99503239afcda4b269ebd5f4ef3fabe48d"
EXTRA = {"tests/caller.rt": "app/src/witnesses.rt", "proofs/Lib.antt": "app/proofs/Lib.antt"}
NAME = r"[A-Za-z_][A-Za-z0-9_'-]*"
START = re.compile(r"^(?:(?:abbrev|opaque|private|pub|postulate|def)\s+)+(" + NAME + r")\s*:")
IMPORT = re.compile(r"^(?:from\s+\S+\s+use\s+|(?:pub\s+)?(?:use|mod|import)\s+)")
LEXEME = re.compile(NAME)
ERRORS = (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError, OverflowError)


def readlines(files, path):
    return files[key(path)].decode().splitlines(keepends=True)


def extract(files, span):
    lines = readlines(files, span["path"])
    first, end = span["line"], span["endLine"]
    require(
        type(first) is int
        and type(end) is int
        and 1 <= first < end <= len(lines) + 1
        and type(span["column"]) is type(span["endColumn"]) is int
        and span["column"] == span["endColumn"] == 1,
        "invalid line interval",
    )
    return "".join(lines[first - 1 : end - 1])


def location(path, start, end):
    return {"path": path, "line": start, "endLine": end}


def index(files, prefix):
    """Preserve the actual statements and imports with one-based half-open spans."""
    definitions, imports, unresolved = {}, [], []
    for path in sorted(files):
        if not (path.startswith(prefix) and path.endswith(".antt")):
            continue
        lines = readlines(files, path)
        current = None
        for line_no, line in enumerate(lines, 1):
            clean = line.partition("--")[0].rstrip()
            if not clean:
                continue
            if IMPORT.match(clean):
                imports.append({**location(path, line_no, line_no + 1), "statement": clean})
                current = None
                continue
            found = START.match(clean)
            if found:
                name = found[1]
                if name in definitions:
                    unresolved.append(f"Repeated definition {name} in {path} line {line_no}")
                current = definitions[name] = {**location(path, line_no, line_no + 1), "formula": clean}
            elif current is not None:
                current["formula"] += "\n" + clean
                current["endLine"] = line_no + 1
            elif prefix == "specs/":
                unresolved.append(f"Unattributed statement in {path} line {line_no}")
    names = set(definitions)
    for name, row in definitions.items():
        row["calls"] = sorted(set(LEXEME.findall(row["formula"])) & (names - {name}))
    return {"definitions": definitions, "imports": imports, "unresolved": unresolved}


def closure(definitions, start):
    """Shortest visible lexical reference path to each definition."""
    seen, pending = {}, [[start]]
    while pending:
        path = pending.pop(0)
        name = path[-1]
        if name in seen:
            continue
        seen[name] = path
        pending.extend([*path, c] for c in definitions.get(name, {}).get("calls", []) if c not in seen)
    return seen


def declaration(app):
    api = tomllib.loads(app["api.toml"].decode())
    compact(api)  # Reject TOML dates and nonfinite numbers as unresolved.
    registry = object_at(app, "policy/bindings.json")
    catalogue = object_at(app, "policy/catalogue.json")
    spec = index(app, "specs/")
    routes = dict(api["route"])
    require("openapi" not in routes, "technical route replaced")
    routes["openapi"] = {"get": api["openapi"], "access": "none"}
    invariant = registry["invariant"]
    return {
        "ranges": api.get("scalar", {}),
        "enums": api.get("enum", {}),
        "fields": api.get("model", {}),
        "state": api.get("state"),
        "interface": {k: api.get(k) for k in ("title", "format", "version", "wire")},
        "routes": routes,
        "clauses": registry["operations"],
        "invariant": invariant,
        "stateSource": {k: v.decode() for k, v in app.items() if k.startswith("state/")},
        "invariantFormula": spec["definitions"].get(invariant),
        "bindings": catalogue,
        "definitions": spec["definitions"],
        "imports": spec["imports"],
        "unresolved": spec["unresolved"],
    }


def unique(rows):
    by_id = {r["operationId"]: r for r in rows}
    require(len(by_id) == len(rows), "repeated operation identity")
    return by_id


def field_lookup(span):
    return {k: span[k] for k in ("path", "line", "endLine")}


def anchor(files, path, text):
    content = files[key(path)].decode()
    require(content.count(text) == 1, f"missing or ambiguous {text} in {path}")
    first = content[: content.index(text)].count("\n") + 1
    return location(path, first, first + len(text.splitlines()))


def named_claims(project, app, gen, controller):
    source = INPUTS + f"claims/{project}.json"
    if source not in controller:
        return {}, []
    claims = object_at(controller, source)
    refs = {}
    for item in claims["properties"]:
        opname, prop, term = item["operationId"], item["propertyId"], item["anchor"]
        origin = key(item["source"])
        prefix = "examples/" + project + "/"
        raw = app[origin.removeprefix(prefix)] if origin.startswith(prefix) else controller[INPUTS + origin]
        contents = raw.decode()
        require(contents.count(term) == 1, f"missing reviewed claim {opname}.{prop}")
        text = contents[contents.index(term) :].split("\n\n", 1)[0].rstrip()
        # Comments following a definition are outside its formula.
        text = text.partition("\n--")[0].rstrip()
        target = MAIN if term.startswith("#[") else SPEC
        generated = anchor(gen, target, text)
        key_ = opname + "." + prop
        require(key_ not in refs, "repeated property record")
        refs[key_] = {
            "propertyId": prop,
            "operationId": opname,
            "symbol": item["symbol"],
            "clause": item["clause"],
            "source": anchor({origin: raw}, origin, text),
            "generated": generated,
            "statement": text,
            "inputSha256": digest(raw),
            "scope": item["scope"],
            "assumptions": item["assumptions"],
            "tests": item["tests"],
        }
    return refs, claims["assumptions"]


def check_assembly(app, gen, *, original=False):
    locations = object_at(gen, "sources.json")
    covered = set()
    for item in locations["assembly"]:
        require(
            item.keys() == {"source", "generated", "sha256"}
            and all(
                item[role].keys() == {"path", "line", "column", "endLine", "endColumn"}
                for role in ("source", "generated")
            ),
            "unexpected source map fields",
        )
        name = key(item["source"]["path"])
        require(name not in covered, f"duplicate assembled file {name}")
        role = EXTRA.get(name, SPEC if name.startswith("specs/") else MAIN)
        destination = item["generated"]
        require(destination["path"] == role, f"misassigned assembled role {name}")
        before = extract(app, item["source"]).encode()
        after = extract(gen, destination).encode()
        require(
            app[name] == before == after and digest(before) == item["sha256"],
            f"source map does not authenticate {name}",
        )
        if name == "proofs/Lib.antt":
            require(destination["line"] == 1, "the submitted proof must start the assembled module")
        if name == "tests/caller.rt":
            require(destination["endLine"] == len(readlines(gen, role)) + 1, "misplaced test caller")
        covered.add(name)
    source = {name for name, raw in app.items() if raw and name.startswith(("specs/", "state/", "bodies/"))}
    if not original:
        source.update(EXTRA)
        require(
            [row["source"]["path"] for row in locations["assembly"][-2:]] == list(EXTRA),
            "expected the test caller and ordinary proof rows in order",
        )
    require(source == covered, f"incomplete assembled source identities {sorted(source ^ covered)}")
    return locations


def method(route):
    verbs = [m for m in ("get", "post", "put", "delete", "patch", "head", "options") if m in route]
    require(len(verbs) == 1, "ambiguous method")
    return verbs[0]


def check_handler(name, actual, approved, generated):
    header = extract(generated, actual["header"])
    require(f"pub fn {name}(" in header, f"wrong header for {name}")
    conditions = [s.strip() for s in header.splitlines() if s.strip().startswith("requires ")]
    goal_lines = [s.strip() for s in header.splitlines() if s.strip().startswith("ensures ")]
    rows = actual["clauses"]
    require(len(rows) == len(approved["clauses"]) == len(goal_lines), f"wrong clause count for {name}")
    goals = []
    for i, (row, decl) in enumerate(zip(rows, approved["clauses"], strict=True)):
        expected = {"consequence": False, **decl}
        require(compact(row["clause"]) == compact(expected), f"wrong clause {name}.{decl['id']}")
        text = extract(generated, row["generated"]).strip()
        require(
            goal_lines[i] == text
            and text.startswith(f"ensures {decl['id']} {{ specs.{decl['predicate']} "),
            f"unbound predicate for {name}.{decl['id']}",
        )
        goals.append(
            {"declaration": expected, "formula": text, "generated": field_lookup(row["generated"])}
        )
    dispatch = actual["dispatch"]
    call = extract(generated, dispatch["call"]).strip()
    require(call == f"let o = {name}({dispatch['arguments']});", f"indirect dispatch for {name}")
    writing = actual["access"] == "transition"
    after, commit = ("o.next", "commit") if writing else ("s", "false")
    require(
        (dispatch["after"], dispatch["commit"]) == (after, commit), f"wrong commit or next state for {name}"
    )
    program = generated[MAIN].decode()
    line = dispatch["call"]["line"]
    body = program.splitlines()
    branch = "\n".join(body[max(0, line - 6) : line + 7])
    require(
        (f"match validate_{name}(c)" in branch or f"if !proven_valid_{name}(&a)" in branch)
        and f"after: {after}, commit: {commit}, effect: Effect::Ran_{name}(" in branch
        and "effect: Effect::NoCall" in branch,
        f"missing validation or state effect in actual dispatch for {name}",
    )
    if writing:
        require(
            f"{approved['decision']}::{approved['success']}(_) => true," in branch
            and "_ => false," in branch,
            f"unknown commit rule for {name}",
        )
    return {
        "header": header.strip(),
        "requires": conditions,
        "ensures": goals,
        "dispatch": {**dispatch, "statement": call},
        "body": actual["body"],
        "validator": actual.get("validation"),
    }


def bytes_term(word):
    return "[ " + ", ".join(str(b) for b in word.encode()) + " ]" if word else "[]"


def g7_edge(gen, name, decl, actual, instance):
    method_name = method(decl)
    path_parts = decl[method_name].removeprefix("/").split("/")
    pieces = []
    for part in path_parts:
        if part.startswith("{") and part.endswith("}"):
            param = part[1:-1]
            field = decl["path"][param]
            pieces.append(f"G.parameter {bytes_term(param)} (G.named {bytes_term(field)} ty-{field})")
        elif part:
            pieces.append("G.literal " + bytes_term(part))
    pattern = "[ " + ", ".join(pieces) + " ]" if pieces else "[]"
    mode = (
        "technical"
        if name == "openapi"
        else {"none": "stateless", "read": "reading", "transition": "writing"}[decl["access"]]
    )
    require(
        instance["entry"] == "entry_" + name
        and instance["binding"] == "bound_" + name
        and instance["key"] == "key_" + name,
        f"misbound G7 identity {name}",
    )
    statements = {
        "declared": f"declaration key_{name} = record {{\n"
        f"  operation = {bytes_term(name)}; method = G.{method_name.upper()}; pattern = {pattern};\n"
        f"  signature = record {{\n  symbol = {bytes_term(name)}; "
        f"contract = {bytes_term(decl.get('contract', ''))}; mode = G.{mode};",
        "planned": f"entry_{name} = record {{\n"
        f"  target = key_{name}; id = {bytes_term(name)}; verb = G.{method_name.upper()}; "
        f"template = {pattern}; call = signature key_{name};",
        "binds": f"pub bound_{name} : G.Binds catalogue key_{name} entry_{name}",
    }
    refs = {tag: anchor(gen, G7, text) for tag, text in statements.items()}
    require(
        actual["symbol"] == instance["symbol"]
        and actual["binding"]["kind"] == instance["kind"]
        and instance["validator"] == "g7-correct D.key_" + name
        and instance["instantiation"] == "g7-local-" + name,
        f"unrelated generated instance {name}",
    )
    refs["instantiation"] = anchor(gen, SPEC, f"pub g7-local-{name} :")
    return refs


def facts(project, app, gen, controller):
    source = declaration(app)
    locations = check_assembly(app, gen, original=digest(controller[TYPED]) == ORIGINAL_TYPED)
    claims, assumptions = named_claims(project, app, gen, controller)
    bindings = object_at(gen, "bindings.json")
    ir = object_at(gen, "ir.json")
    operations = unique(ir["operations"])
    instance = object_at(gen, "instance.json")
    generated = unique(instance["operations"])
    schema = object_at(gen, "openapi.json")
    exports = {
        entry["operationId"]: (path, verb, entry)
        for path, methods in schema["paths"].items()
        for verb, entry in methods.items()
    }
    names = set(source["routes"])
    catalogue = source["bindings"]
    marker = (f"\nghost {{ use Rattle.{catalogue['crateName']}.specs.Generality as g7 }};").encode()
    prefix, separator, _ = gen[MAIN].partition(marker)
    require(
        separator and gen[MAIN].count(marker) == 1 and instance["typed"] == digest(prefix),
        "changed or unresolved typed implementation boundary",
    )
    require(
        len(exports) == sum(map(len, schema["paths"].values()))
        and exports.keys() == names - {"openapi"}
        and gen["openapi.json"] == gen["app/src/openapi.json"]
        and names
        == bindings.keys()
        == operations.keys()
        == generated.keys()
        == catalogue["properties"].keys()
        == source["clauses"].keys(),
        "the manifest, operation map, schema, catalogue and binding sets differ",
    )
    require(
        ir["scalar"] == source["ranges"]
        and ir["model"] == source["fields"]
        and ir["enums"] == source["enums"]
        and ir["wire"] == source["interface"]["wire"] == catalogue["wire"]
        and ir["profile"] == catalogue["profile"],
        "changed scalar, model, enumeration or schema profile",
    )
    spec = index({SPEC: gen[SPEC]}, "app/specs/")
    definitions = spec["definitions"]
    require(not spec["unresolved"] and not source["unresolved"], "unresolved formula source")
    for term, row in source["definitions"].items():
        require(row["formula"] in definitions[term]["formula"], f"unlinked definition {term}")
    require(
        source["invariant"] in definitions
        and f"use Rattle.{catalogue['crateName']}.specs as specs" in gen["app/proofs/Lib.antt"].decode(),
        "missing invariant or production proof import",
    )
    for scalar, value in source["ranges"].items():
        require(
            f"Valid{scalar} v = ({value['min']} ≤ v) × (v ≤ {value['max']})"
            in definitions["Valid" + scalar]["formula"],
            f"changed formal domain {scalar}",
        )
    routed, dependencies = {}, {}
    for name in sorted(names):
        route = source["routes"][name]
        op, actual, inst = operations[name], bindings[name], generated[name]
        spec_entry = source["clauses"][name]
        verb = method(route)
        where = locations["declaration"]["openapi" if name == "openapi" else "route." + name]
        text = readlines(app, "api.toml")[where["line"] - 1]
        require(
            where["path"] == "api.toml" and text[where["column"] - 1 : where["endColumn"] - 1] == name,
            f"misattributed manifest span {name}",
        )
        require(
            route[verb] == op["template"]
            and verb.upper() == op["method"]
            and route["access"] == actual["access"] == inst["access"] == op["access"]
            and route.get("contract") == op["contract"]
            and route.get("body") == op["body"] == inst["body"]
            and route.get("path", {}) == op["path"]
            and route.get("query", {}) == op["query"]
            and route.get("ok") == op["ok"] == inst["response"]
            and route.get("errors", {}) == op["errors"] == inst["errors"]
            and set(spec_entry.get("errors", {})) == set(op["errors"])
            and actual["operationId"] == name
            and actual["claims"] == op["claims"] == catalogue["properties"][name]
            and actual["symbol"] == op["symbol"] == f"{catalogue['crateName']}::{name}"
            and op["technical"] == (name == "openapi"),
            f"declaration mismatch {name}",
        )
        expected = {
            "decision": "",
            "success": "",
            "outcome": None,
            "errors": {},
            "clauses": [],
            "value": None,
            **spec_entry,
        }
        expected["clauses"] = [{"consequence": False, **row} for row in expected["clauses"]]
        require(compact(actual["binding"]) == compact(expected), f"substituted binding {name}")
        if name != "openapi":
            path, method_name, endpoint = exports[name]
            require(
                (path, method_name) == (route[verb], verb)
                and endpoint["x-proven-contract-ids"] == actual["claims"]
                and endpoint["responses"].keys() == op["responses"].keys(),
                f"inconsistent OpenAPI operation {name}",
            )
        if claims:
            related = [r for r in claims.values() if r["operationId"] == name]
            require(
                {r["propertyId"] for r in related} == set(actual["claims"]), f"disconnected claims {name}"
            )
            for entry in related:
                target = {"step": "dispatch", "history": "initial", "input": "validate_" + name}.get(
                    entry["clause"], name
                )
                require(
                    entry["symbol"] == catalogue["crateName"] + "::" + target,
                    f"misassigned symbol for {name}.{entry['propertyId']}",
                )
                if spec_entry["kind"] == "handler":
                    entry["function"] = anchor(gen, MAIN, f"pub fn {target}(")
        row = {
            "manifest": where,
            "route": route,
            "symbol": actual["symbol"],
            "policy": spec_entry,
            "responses": op["responses"],
            "technical": op["technical"],
            "claims": actual["claims"],
            "access": actual["access"],
            "selector": g7_edge(gen, name, route, actual, inst),
        }
        roots = {}
        if spec_entry["kind"] == "handler":
            row.update(check_handler(name, actual, spec_entry, gen))
            require(actual["body"] in locations["assembly"], f"disconnected body {name}")
            for clause in spec_entry["clauses"]:
                roots[clause["id"]] = clause["predicate"]
            for key_ in ("rule", "model", "unique"):
                roots[key_] = inst[key_]
            roots["dispatch"] = actual["dispatch"]["edge"]
            roots["step"] = "Step"
            if "validation" in actual:
                roots["validator"] = "Validation_" + name
            if "History" in definitions:
                roots["history"] = "History"
            roots.update(
                {
                    "requires." + p: p
                    for s in row["requires"]
                    for p in re.findall(r"specs\.(" + NAME + r")", s)
                }
            )
        elif spec_entry["kind"] == "constant":
            roots["constant"] = "g7-fixed-" + name
        roots["applied"] = "g7-applied-" + name
        roots["invariant"] = source["invariant"]
        row["formulas"] = {}
        for tag, term in roots.items():
            require(term in definitions, f"unknown typed predicate {name}.{term}")
            row["formulas"][tag] = term
            dependencies[name + "." + tag] = closure(definitions, term)
        routed[name] = row
    used = set().union(*(set(d) for d in dependencies.values()))
    important = {k: v for k, v in definitions.items() if k in used}
    return {
        "operations": routed,
        "properties": claims,
        "assumptions": assumptions,
        "definitions": important,
        "imports": spec["imports"],
        "sourceMap": locations["assembly"],
        "dependencies": dependencies,
        "implementation": {
            k: instance[k] for k in ("entry", "dispatch", "coverage", "selection", "typed", "trace")
        },
    }
