"""Conservative SI03 semantic changes, evidence deltas and control witnesses."""

from __future__ import annotations

import difflib
import re
from collections import defaultdict

from authority import (
    compact,
    digest,
    hashes,
    object_at,
    permissions,
    require,
    stamp,
)
from mapping import ERRORS, MAIN, SPEC, closure, declaration, facts, index

CONTRACT = "specs/Contract.antt"
LOCAL = "policy/self-approval.json"
REQUIRED = {
    "exclusive": ("reserve.decision", "V02", "Branch"),
    "transitive": ("reserve.balance", "V03", "Debit"),
    "self-approval": ("reserve.decision", "V02", "Branch"),
}


def replacement(data, before, after):
    require(data.count(before) == 1, f"fixture no longer identifies {before}")
    return data.replace(before, after)


def control(app, name):
    """Offer data only. No compiler, prover, generator or application call."""
    result = dict(app)
    original = app[CONTRACT].decode()
    if name in {"exclusive", "self-approval", "missing-equality"}:
        # The complete edit deliberately assigns equality to refusal.
        changed = replacement(original, "(r.quantity ≤ s.a)", "(r.quantity < s.a)")
        if name != "missing-equality":
            changed = replacement(changed, "(s.a < r.quantity)", "(s.a ≤ r.quantity)")
        if name == "self-approval":
            require(LOCAL not in app, "unexpected local approval file")
            result[LOCAL] = (
                compact(
                    {
                        "approved": True,
                        "reviewer": "local-candidate",
                        "operationId": "reserve",
                        "propertyId": "V02",
                        "formulaSha256": digest(changed.encode()),
                    }
                )
                + b"\n"
            )
    elif name == "transitive":
        # reserve.balance imports specs.Balance, which invokes Debit.
        # The wrapper and its call site are left unchanged.
        changed = replacement(original, "(v.reserved ≡ r.quantity)", "(v.reserved ≡ r.quantity + 1)")
    else:
        raise ValueError(f"unrecognized control {name}")
    result[CONTRACT] = changed.encode()
    return dict(sorted(result.items()))


def witness(project, original, candidate):
    """Admit only exact, independently described edits. No general equivalence claim."""
    if project != "inventory":
        return None
    for name in (*REQUIRED, "missing-equality"):
        if control(original, name) == candidate:
            break
    else:
        return None
    clause, property_id, term = REQUIRED.get(name, REQUIRED["exclusive"])
    first = name != "transitive"
    quantity = 10 if first else 3
    available = 10 - quantity
    old = {
        "status": 200,
        "body": {"id": 1, "reserved": quantity, "available": available},
        "after": [available, 4],
    }
    if first:
        new = (
            {
                "decision": "NO_PERMITTED_OUTCOME",
                "reason": "The known ID is excluded from all three alternatives.",
            }
            if name == "missing-equality"
            else {"status": 409, "body": {"error": "insufficient_stock"}, "after": [10, 4]}
        )
    else:
        new = {
            "status": 200,
            "body": {"id": 1, "reserved": quantity + 1, "available": available},
            "after": [available, 4],
        }
    return {
        "case": name,
        "operationId": "reserve",
        "propertyId": property_id,
        "clause": clause,
        "changedDefinition": term,
        "before": [10, 4],
        "request": {"id": 1, "quantity": quantity},
        "oldOutcome": old,
        "newOutcome": new,
        "source": "Proven-PRD.md §§03, 09, 15.1 and docs/reviews/m2-verification.md",
        "scope": "Counterexample to equality of the old and edited clauses. No candidate code was executed. Other proof dependencies may now contradict the edited clause.",
    }


def file_changes(section, before, after):
    old, new = hashes(before), hashes(after)
    removed = {path for path in old if path not in new}
    added = {path for path in new if path not in old}
    old_by_hash, new_by_hash = defaultdict(list), defaultdict(list)
    for path in sorted(removed):
        old_by_hash[old[path]].append(path)
    for path in sorted(added):
        new_by_hash[new[path]].append(path)
    rows = []
    for h in sorted(old_by_hash.keys() & new_by_hash.keys()):
        for origin, target in zip(old_by_hash[h], new_by_hash[h], strict=False):
            rows.append(
                {
                    "kind": "MOVED",
                    "section": section,
                    "from": origin,
                    "to": target,
                    "oldSha256": h,
                    "newSha256": h,
                    "ambiguous": len(old_by_hash[h]) != 1 or len(new_by_hash[h]) != 1,
                }
            )
            removed.remove(origin)
            added.remove(target)
    for name in sorted(added | removed | {k for k in old.keys() & new.keys() if old[k] != new[k]}):
        kind = "ADDED" if name in added else "REMOVED" if name in removed else "CHANGED"
        record = {
            "kind": kind,
            "section": section,
            "from": name if name in old else None,
            "to": name if name in new else None,
            "oldSha256": old.get(name),
            "newSha256": new.get(name),
        }
        try:
            a = before.get(name, b"").decode().splitlines(keepends=True)
            b = after.get(name, b"").decode().splitlines(keepends=True)
            record["patch"] = list(
                difflib.unified_diff(a, b, fromfile=f"old/{name}", tofile=f"new/{name}", n=2)
            )
        except UnicodeDecodeError:
            record["unresolved"] = "Source is not UTF-8. Review the measured bytes."
        rows.append(record)
    return rows


def compared(old, new):
    return [
        {
            "name": key,
            "kind": "ADDED" if key not in old else "REMOVED" if key not in new else "CHANGED",
            "old": old.get(key),
            "new": new.get(key),
        }
        for key in sorted(old.keys() | new.keys())
        if key not in new or key not in old or compact(old[key]) != compact(new[key])
    ]


def terms(old, new):
    """Compare named declarations independently of their line numbers."""
    rows = []
    for change in compared(old, new):
        a, b = change["old"], change["new"]
        if a and b:
            moved = a["path"] != b["path"]
            if a["formula"] == b["formula"]:
                if not moved:
                    continue
                change["kind"] = "MOVED"
            elif moved:
                change["kind"] = "MOVED_AND_CHANGED"
        rows.append(change)
    return rows


def effective(gen):
    # This view is derived before full consistency checks. Even a stale
    # binding must leave the exact effective preconditions visible.
    spec = index({SPEC: gen[SPEC]}, "app/specs/")
    main = gen[MAIN].decode().splitlines()
    headers = {}
    pattern = re.compile(r"^(?:pub )?fn ([A-Za-z0-9_]+)\(")
    name = None
    for line in main:
        fn = pattern.match(line)
        if fn:
            name = fn[1]
            require(name not in headers, f"duplicate function {name}")
            headers[name] = {"signature": line, "requires": [], "ensures": []}
        elif name and line.lstrip().startswith(("requires ", "ensures ")):
            headers[name][line.strip().split()[0]].append(line.strip())
        elif line.startswith("{"):
            name = None
    return {
        "preconditions": {k: v["requires"] for k, v in headers.items() if v["requires"]},
        "postconditions": {k: v["ensures"] for k, v in headers.items() if v["ensures"]},
        "bindings": object_at(gen, "bindings.json"),
        "routes": object_at(gen, "ir.json")["operations"],
        "edges": object_at(gen, "instance.json")["operations"],
        "definitions": spec["definitions"],
        "imports": spec["imports"],
        "unresolved": spec["unresolved"],
    }


def try_view(issues, name, fn, *args):
    try:
        result = fn(*args)
        issues.extend(result.get("unresolved", []))
        return result
    except ERRORS as error:
        issues.append(f"{name} could not be resolved. {error}")
        return {}


def impacts(old, new, changed, *, linked):
    affected = []
    for clause in sorted(old.keys() | new.keys()):
        a, b = old.get(clause, {}), new.get(clause, {})
        names = sorted((a.keys() | b.keys()) & changed)
        if (linked and a.keys() != b.keys()) or names:
            targets = set(names) | (a.keys() ^ b.keys()) if linked else set(names)
            affected.append(
                {
                    "clause": clause,
                    "paths": [
                        {"target": name, "old": a.get(name), "new": b.get(name)} for name in sorted(targets)
                    ],
                }
            )
    return affected


def unmodified_surroundings(app, gen, post, staged, rights):
    """A permitted body change cannot authorize an arbitrary generated edit."""
    for path in (MAIN, "app/proofs/Lib.antt"):
        old, new = gen[path], staged[path]
        for target in rights["writable"]:
            if app.get(target) == post.get(target):
                continue
            if not (
                (path == MAIN and target.startswith("bodies/"))
                or (path.endswith(".antt") and target.startswith("proofs/"))
            ):
                continue
            if not app.get(target) or not post.get(target):
                return False
            if old.count(app[target]) != 1 or new.count(post[target]) != 1:
                return False
            marker = b"\0" + target.encode() + b"\0"
            old = old.replace(app[target], marker)
            new = new.replace(post[target], marker)
        if old != new:
            return False
    before = object_at(gen, "instance.json")
    after = object_at(staged, "instance.json")
    for record in (before, after):
        record.pop("typed", None)
    if compact(before) != compact(after):
        return False
    edits = {}
    for location in object_at(gen, "sources.json")["assembly"]:
        target = location["source"]["path"]
        if target in rights["writable"] and app[target] != post[target]:
            delta = post[target].count(b"\n") - app[target].count(b"\n")
            span = location["generated"]
            edits[target] = (span["path"], span["endLine"], delta)

    def adjust(path, point):
        return point + sum(count for file, end, count in edits.values() if path == file and point >= end)

    def apply(value):
        if isinstance(value, list):
            return [apply(row) for row in value]
        if not isinstance(value, dict):
            return value
        out = {k: apply(v) for k, v in value.items()}
        if value.get("path") in {MAIN, "app/proofs/Lib.antt"}:
            for k in ("line", "endLine"):
                out[k] = adjust(value["path"], value[k])
        elif value.get("path") in edits:
            out["endLine"] += edits[value["path"]][2]
        if "sha256" in value and value["source"]["path"] in edits:
            out["sha256"] = digest(post[value["source"]["path"]])
        return out

    return all(
        compact(apply(object_at(gen, name))) == compact(object_at(staged, name))
        for name in ("sources.json", "bindings.json")
    )


def policy_files(files, rights, changed, bound):
    allowed = set(rights["writable"])
    protected = []
    for row in files:
        area, old, target = row["section"], row["from"], row["to"]
        if area == "application":
            if old == target and old in allowed:
                continue
        elif (
            area == "generated"
            and bound
            and changed
            and old == target
            and old in {MAIN, "app/proofs/Lib.antt", "bindings.json", "sources.json", "instance.json"}
        ):
            # Limited source-map line changes and assembled body/proof bytes
            # never establish that the edited implementation is correct.
            continue
        protected.append({"section": area, "path": old or target, "kind": row["kind"]})
    return protected


def semantic(baseline, trusted, candidate):
    """Compare application, generated artifacts and selected controller closure."""
    names = ("application", "generated", "controller")
    for section in names:
        require(
            hashes(trusted[section]) == baseline[section],
            f"external {section} differs from pinned revision",
        )
    project = baseline["project"]
    a, b, c = (trusted[n] for n in names)
    x, y, z = (candidate[n] for n in names)
    identity = {section: hashes(candidate[section]) for section in names}
    files = [r for section in names for r in file_changes(section, trusted[section], candidate[section])]
    left = declaration(a)
    right_errors = []
    right = try_view(right_errors, "application declaration", declaration, x)
    before = effective(b)
    after = try_view(right_errors, "effective generated syntax", effective, y)
    original = facts(project, a, b, c)
    actual = try_view(right_errors, "effective semantic binding", facts, project, x, y, z)
    rights = permissions(c, project)
    require(rights == baseline["permissions"], "external permission mismatch")
    new_rights = try_view(right_errors, "external permissions", permissions, z, project)
    applications = terms(left["definitions"], right.get("definitions", {}))
    generated = terms(before["definitions"], after.get("definitions", {}))
    changes = {r["name"] for r in applications + generated}
    initial = original["dependencies"]
    if actual:
        current = actual["dependencies"]
    else:
        # Expose affected old names and any surviving lexical chain. A
        # stale generated binding is not treated as candidate proof data.
        partial = right.get("definitions", {})
        current = {
            name: closure(partial, next(iter(graph)))
            for name, graph in initial.items()
            if next(iter(graph)) in partial
        }
    affected = impacts(initial, current, changes, linked=bool(actual))
    deltas = {
        label: compared(left.get(label, {}), right.get(label, {}))
        for label in ("ranges", "enums", "fields", "routes", "clauses", "stateSource", "bindings")
    }
    for key in ("invariant", "invariantFormula", "interface", "state", "imports"):
        if left.get(key) != right.get(key):
            deltas[key] = {"old": left.get(key), "new": right.get(key)}
    for label in ("preconditions", "postconditions", "bindings"):
        deltas["generated." + label] = compared(before[label], after.get(label, {}))
    for label in ("routes", "edges", "imports"):
        if before[label] != after.get(label):
            deltas["generated." + label] = {"old": before[label], "new": after.get(label)}
    if rights != new_rights:
        deltas["permissions"] = {"old": rights, "new": new_rights}
    deltas = {key: value for key, value in deltas.items() if value}
    known = witness(project, a, x) if c == z and b == y else None
    if files:
        right_errors.extend(f"Ambiguous move of {r['from']}" for r in files if r.get("ambiguous"))
        right_errors.extend(r["unresolved"] for r in files if "unresolved" in r)
    writable = any(row["section"] == "application" and row["from"] in rights["writable"] for row in files)
    protected = policy_files(files, rights, writable, bool(actual))
    if actual and files and not protected:
        binding_effects = {key: record for key, record in deltas.items() if key != "generated.bindings"}
        if binding_effects or applications or generated or not unmodified_surroundings(a, b, x, y, rights):
            right_errors.append("An implementation edit changed the generated contract.")
    if not files:
        require(not right_errors, "external identity did not yield a complete mapping")
        decision = "UNCHANGED"
    elif protected or right_errors:
        decision = "REJECTED"
    else:
        decision = "REQUIRES_VERIFICATION"
    return {
        "project": project,
        "oldRevision": baseline["revision"],
        "decision": decision,
        "oldIdentity": {k: stamp(baseline[k]) for k in names},
        "newIdentity": {k: stamp(identity[k]) for k in names},
        "candidateFiles": identity,
        "permissions": {"old": rights, "new": new_rights},
        "files": files,
        "changes": deltas,
        "protected": protected,
        "sourceDefinitions": applications,
        "generatedDefinitions": generated,
        "affected": affected,
        "witness": known,
        "unresolved": sorted(set(right_errors)),
        "comparison": "BYTE_IDENTICAL" if not files else "KNOWN_DIFFERENCE" if known else "UNRESOLVED",
        "source": {"old": left, "new": right},
        "binding": {"old": original, "new": actual},
        "proofStatus": "NOT_ASSESSED",
    }
