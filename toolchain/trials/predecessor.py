"""Conservative source admission for additions and proof-only repairs.

Project the authenticated, complete predecessor in the controller before
arm selection. Compare the public submission before issuing even a draft
check, both on the host and inside the worker. No generated output, imported
project code or proposal-provided authority enters the comparison.

This rejects changes to protected declarations. It cannot certify meaning
or compare elaborated terms. Retain the independent post-review and U04.
"""

from __future__ import annotations

import re
import tomllib

from toolchain.trials.channel import Refusal, decode, digest, identity, require
from toolchain.trials.files import SKILLS, fingerprint, valid

FORMAT = "proven.trials.predecessor.v1"
API = "api.toml"
REGISTRY = "policy/bindings.json"
CATALOGUE = "policy/catalogue.json"
DOCS = "policy/documentation.json"
UNIT = "policy/unit.json"
WITNESSES = "specs/Witnesses.antt"
PROOFS = "proofs/Lib.antt"
TEST = "tests/caller.rt"
IMPORTS = "specs/Imports.antt"
MODULES = {
    IMPORTS,
    "specs/Contract.antt",
    "specs/Models.antt",
    "specs/Preservation.antt",
}
TABLES = {
    API: ("route", "scalar", "enum", "model"),
    REGISTRY: ("operations",),
    CATALOGUE: ("contracts", "properties"),
    DOCS: ("examples",),
}
LISTS = {REGISTRY: ("evidenceOrder",), CATALOGUE: ("reserved",)}
COVERAGE = "abbrev pub Coverage : Type 0\n"
GOAL = "pub initial-returns-clause-examples "
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
DECLARATION = re.compile(r"(?:pub|abbrev|unfoldable|opaque|private|instance)\s")
IMPORT = re.compile(r"(?:pub\s+)?(?:use|from)\s")
NATIVE = re.compile(r"(?:#\[test\]|(?:pub\s+)?fn\s)")
TARGETS = ("AI02", "AI04", "AI06")
DIRECTIVES = {"as", "mod", "module", "use", "from", "import", "open", "export"}


def protect(ok, area):
    require(ok, "Protected predecessor input differs or is missing: " + area)


def sequence(values, area):
    protect(
        type(values) is list
        and all(type(x) is str and x for x in values)
        and len(values) == len(set(values)),
        area,
    )
    return [identity(x) for x in values]


def projection(files):
    """Record whole old definitions, including optional and nested fields."""
    fixed, entries, rosters = {}, {}, {}
    for path, groups in TABLES.items():
        raw = files[path]
        data = tomllib.loads(raw) if path == API else decode(raw.encode())
        protect(type(data) is dict, path)
        for group in groups:
            values = data.pop(group, {})
            protect(type(values) is dict, path + "/" + group)
            entries[group] = {key: identity(x) for key, x in values.items()}
        for name in LISTS.get(path, ()):
            rosters[name] = sequence(data.pop(name, []), path + "/" + name)
        if path == API:
            # Release text can change independently of the protected grammar.
            data.pop("title", None)
            data.pop("version", None)
        fixed[path] = identity(data)
    units = decode(files[UNIT].encode())
    protect(type(units) is dict and units, UNIT)
    targets = {key: sequence(x, UNIT) for key, x in units.items()}
    return {"fixed": fixed, "entries": entries, "rosters": rosters, "units": targets}


def prefix(text):
    return [len(text), digest(text.encode())]


def remainder(original, text, area):
    n, expected = original
    protect(digest(text[:n].encode()) == expected, area)
    return text[n:]


def split_witnesses(text):
    parts = text.split("\n" + COVERAGE)
    protect(len(parts) == 2, WITNESSES + "/Coverage")
    head, rest = parts
    pair = rest.split("\npub witnesses :")
    protect(len(pair) == 2, WITNESSES + "/witnesses")
    rule, proof = pair
    typ, sep, body = proof.partition("\nwitnesses ")
    protect(sep and body.strip() and rule.startswith("Coverage ="), WITNESSES)
    return head.rstrip() + "\n", rule.rstrip(), typ


def normalize(base):
    valid(base)
    shape = projection(base)
    protect(shape["entries"]["route"], API + "/route")
    protect(any(p.startswith("state/") for p in base), "initial state")
    formulas = base[WITNESSES]
    head, rule, typ = split_witnesses(formulas)
    proof = base[PROOFS]
    prelude, mark, body = proof.partition("\n" + GOAL)
    protect(mark and body and "\n" in body, PROOFS)
    guard = {
        "witnessHead": prefix(head),
        "witnessRule": prefix(rule),
        "witnessType": identity(typ),
        "proofHead": prefix(prelude.rstrip() + "\n"),
        "proofGoal": identity(body.split("\n", 1)[0]),
    }
    preserve = {p: prefix(base[p]) for p in (MODULES | {TEST}) if p in base}
    protect(TEST in preserve and "specs/Contract.antt" in preserve, "test or contract")
    return {
        "format": FORMAT,
        "files": fingerprint(base),
        "shape": shape,
        "prefixes": preserve,
        "guard": guard,
    }


def project(base):
    """Store only public names, lengths and digests in the trusted ticket."""
    try:
        return normalize(base)
    except Refusal:
        raise
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError) as exc:
        raise Refusal("Malformed extension baseline") from exc


def additions(path, extra):
    """The first added code must start a top-level declaration."""
    if not extra.strip():
        return
    logic = path.endswith(".antt")
    comment = "--" if logic else "//"
    for line in extra.splitlines():
        if line.strip() and not line.lstrip().startswith(comment):
            if path == IMPORTS:
                ok = IMPORT.match(line)
            elif path == PROOFS:
                ok = IMPORT.match(line) or DECLARATION.match(line)
            elif logic:
                ok = DECLARATION.match(line)
            else:
                ok = NATIVE.match(line)
            protect(ok, path + "/new declaration")
            break


def factors(text):
    """Only add a conjunction of names or explicitly grouped propositions."""
    area = WITNESSES + "/Coverage"
    if not text.strip():
        return
    protect(not any(m in text for m in ("--", "{-", "-}", '"', ";", "\r")), area)
    i = 0
    size = len(text)

    def start(at):
        while at < size and text[at].isspace():
            at += 1
        return at

    i = start(i)
    while i < size:
        protect(text[i] == "×", area)
        i = start(i + 1)
        protect(i < size, area)
        if text[i] == "(":
            level, begin = 1, i + 1
            i += 1
            while i < size and level:
                level += (text[i] == "(") - (text[i] == ")")
                i += 1
            protect(level == 0 and text[begin : i - 1].strip(), area)
        else:
            name = NAME.match(text, i)
            protect(name, area)
            i = name.end()
        i = start(i)


def fixed_imports(header, proof):
    """Keep the supplied module, import targets and aliases in force.

    The proof-only profile has a closed prelude. Names imported using
    aliases may qualify a reference but may not become local binders.
    """
    aliases = set(re.findall(r"\bas\s+([A-Za-z_][A-Za-z0-9_]*)", header))
    protect(aliases, PROOFS + "/aliases")
    for line in proof.split("\n"):
        statement = line.partition("--")[0]
        protect(
            not any(c in statement for c in ("{-", "-}", "\r", "\u2028", "\u2029")),
            PROOFS + "/prelude",
        )
        for token in re.finditer(r"\w+", statement):
            name = token.group()
            protect(name not in DIRECTIVES, PROOFS + "/imports")
            if name in aliases:
                protect(statement.startswith(".", token.end()), PROOFS + "/aliases")


def declarations(code, guard, *, proof_only):
    head, rule, typ = split_witnesses(code[WITNESSES])
    additions(WITNESSES, remainder(guard["witnessHead"], head, WITNESSES))
    factors(remainder(guard["witnessRule"], rule, WITNESSES))
    protect(identity(typ) == guard["witnessType"], WITNESSES + "/signature")
    proof = remainder(guard["proofHead"], code[PROOFS], PROOFS)
    goals = [s[len(GOAL) :] for s in proof.splitlines() if s.startswith(GOAL)]
    protect(
        len(goals) == 1 and identity(goals[0]) == guard["proofGoal"],
        PROOFS + "/signature",
    )
    additions(PROOFS, proof)
    if proof_only:
        fixed_imports(code[PROOFS][: guard["proofHead"][0]], proof)


def preserve(plan, code, arm, *, proof_only):
    protect(
        set(plan) == {"format", "files", "shape", "prefixes", "guard"}
        and plan["format"] == FORMAT
        and arm in ("A", "B", "C"),
        "controller projection",
    )
    old = plan["shape"]
    actual = projection(code)
    protect(
        old.keys() == actual.keys()
        and all(old[key].keys() == actual[key].keys() for key in actual)
        and old["entries"]["route"]
        and old["entries"]["operations"]
        and old["entries"]["properties"]
        and old["units"],
        "controller projection",
    )
    for name in TABLES:
        protect(old["fixed"][name] == actual["fixed"][name], name)
    for area, entries in old["entries"].items():
        for key, pin in entries.items():
            protect(actual["entries"][area].get(key) == pin, area + "/" + key)
    for name, pins in old["rosters"].items():
        retained = set(pins)
        ordered = [v for v in actual["rosters"][name] if v in retained]
        protect(
            ordered == pins if name == "evidenceOrder" else set(ordered) == retained,
            name,
        )
    for name, pins in old["units"].items():
        protect(set(pins) <= set(actual["units"][name]), UNIT + "/" + name)

    routes = actual["entries"]["route"]
    added = routes.keys() - old["entries"]["route"].keys()
    protect(len(added) <= 1, "extension operation count")
    for section in ("operations", "properties"):
        protect(
            actual["entries"][section].keys() - old["entries"][section].keys() <= added,
            section,
        )
    paths = plan["files"]
    protect(
        (set(TABLES) | {TEST, UNIT, PROOFS, WITNESSES, "specs/Contract.antt"})
        <= paths.keys()
        and any(p.startswith("state/") for p in paths),
        "controller input inventory",
    )
    visible = {p for p in paths if arm != "A" or not p.startswith(SKILLS)}
    protect(visible <= code.keys(), "removed file")
    allowed = MODULES | {
        "bodies/" + key + ".rt" for key in added if NAME.fullmatch(key)
    }
    protect(code.keys() - visible <= allowed, "unauthorized file")
    declarations(code, plan["guard"], proof_only=proof_only)
    hashes = fingerprint(code)
    if proof_only:
        protect(visible == code.keys(), "proof-only file inventory")
        for path in visible - {PROOFS}:
            protect(hashes[path] == paths[path], path)
        return
    for path in visible:
        if path in TABLES or path in (PROOFS, UNIT, WITNESSES):
            continue
        if path in MODULES or path == TEST:
            stamp = plan["prefixes"][path]
            protect(stamp[1] == paths[path], path)
            additions(path, remainder(stamp, code[path], path))
        else:
            protect(hashes[path] == paths[path], path)
    for path in MODULES.intersection(code.keys() - visible):
        additions(path, code[path])


def admit(config, files):
    """Raise a model-visible policy refusal without publishing private evidence."""
    try:
        protect(
            config["profile"] == "operator" and config["start"] == "supplied", "profile"
        )
        protect(config["task"] in TARGETS, "assignment")
        preserve(
            config["predecessor"],
            valid(files),
            config["arm"],
            proof_only=config["task"] == "AI04",
        )
    except Refusal:
        raise
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
        OverflowError,
    ) as exc:
        raise Refusal(
            "Missing predecessor approval or malformed extension input"
        ) from exc
