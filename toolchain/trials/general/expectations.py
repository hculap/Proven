"""Independent, pre-measurement input contract. No imports from Proven or submitted code."""

import re

from sealed import digest, fields, local, need, parse, pin, text, token

PROFILE = "general-v1"
TASKS = {
    "G7": "new",
    "AI01": "new",
    "AI02": "extension",
    "AI04": "proof",
    "AI05": "body",
    "AI06": "extension",
    "AI08": "safety",
    "AI09": "new",
    "AI10": "replay",
}
ROLES = ("domainOwner", "verificationReviewer", "executionReviewer")


def line(raw, key):
    rows = [s[len(key) + 1 :] for s in text(raw).splitlines() if s.startswith(key + "=")]
    need(
        len(rows) == 1 and rows[0] and rows[0] == rows[0].strip(), f"missing or contradictory {key}"
    )
    return rows[0]


def reviewer(raw, role, target):
    need(
        role in ROLES and line(raw, "role") == role and line(raw, "target") == pin(target),
        "unrelated decision",
    )
    if role == ROLES[0]:
        need(
            line(raw, "decision") == "INTENT_ONLY" and line(raw, "statement"),
            "record owner intent only",
        )
    else:
        need(line(raw, "decision") == "APPROVE", "review absent or rejected")
    return token(line(raw, "reviewer"))


def strings(items):
    need(
        type(items) is list
        and items
        and all(type(i) is str and i.strip() for i in items)
        and len(set(items)) == len(items),
        "nonempty distinct strings required",
    )
    return items


def ordered(obj):
    fields(obj, "cases", "case list")
    items = obj["cases"]
    need(type(items) is list and items and len(items) <= 1000, "missing or excessive cases")
    names = [token(v["id"]) for v in items]
    strings(names)
    return dict(zip(names, items))


def endpoint(value):
    need(
        type(value) is str and re.fullmatch(r"/[!-~]*", value) and "#" not in value,
        "invalid origin target",
    )
    return value


def matches(template, target):
    components = template.split("/")
    actual = target.split("?", 1)[0].split("/")
    return len(components) == len(actual) and all(
        a == b or (b and re.fullmatch(r"\{[a-zA-Z_][a-zA-Z0-9_]*\}", a))
        for a, b in zip(components, actual)
    )


def cases(raw):
    group = ordered(parse(raw))
    kinds = [x["kind"] for x in group.values()]
    need(
        kinds.count("unit") == 1 and kinds.count("mutation") == 1 and "http" in kinds,
        "unit, HTTP and mutation required",
    )
    prev = 1000
    probes = {}
    docs = []
    for name, row in group.items():
        kind = row["kind"]
        fields(row, "key id kind probes" if kind == "http" else "key id kind", "protected test")
        key = row["key"]
        need(
            type(key) is int and prev < key < 2**64 and kind in ("unit", "http", "mutation"),
            "ordered standalone observations required",
        )
        prev = key
        if kind != "http":
            continue
        need(
            type(row["probes"]) is list and 0 < len(row["probes"]) <= 4096,
            "empty or oversized HTTP history",
        )
        for i, p in enumerate(row["probes"]):
            fields(
                p,
                "method target status document"
                + (" content" if p["method"] == "POST" else "")
                + ("" if p["document"] else " body"),
                "HTTP probe",
            )
            status = p["status"]
            need(
                type(status) is int
                and 100 <= status < 600
                and p["method"] in ("GET", "POST")
                and type(p["document"]) is bool,
                "malformed HTTP expectation",
            )
            endpoint(p["target"])
            if p["method"] == "POST":
                need(type(p["content"]) is str, "send exact raw UTF-8 bytes")
            if p["document"]:
                need(status == 200 and p["method"] == "GET", "invalid schema expectation")
                docs.append(name)
            else:
                need(type(p["body"]) is dict, "object response required")
            probes[f"{name}:{i}"] = p
    need(docs, "require an embedded OpenAPI comparison")
    return group, probes


def criteria(raw, probes):
    doc = parse(raw)
    fields(doc, "format task project timeoutSeconds writable operations", "criteria")
    need(
        doc["format"] == "proven.judging.criteria.v1" and doc["task"] in TASKS,
        "unsupported task or policy",
    )
    token(doc["project"])
    need(
        type(doc["timeoutSeconds"]) is int and doc["timeoutSeconds"] > 0,
        "bounded operation timeout required",
    )
    mode = TASKS[doc["task"]]
    writable = doc["writable"]
    if mode in ("proof", "body"):
        need(len(writable) == 1, "a supplied repair has exactly one reviewed file")
        for path in strings(writable):
            need(
                (mode == "proof" and path == "proofs/Lib.antt")
                or (mode == "body" and re.fullmatch(r"bodies/[a-zA-Z_][a-zA-Z0-9_]*\.rt", path)),
                "task cannot modify this file",
            )
    else:
        need(writable == [], "unexpected edit authority")
    ops = doc["operations"]
    need(type(ops) is dict and ops, "declare operations")
    endpoints = set()
    for label, op in ops.items():
        token(label)
        fields(op, "method template access decisions boundaries", "operation criteria")
        identity = (op["method"], endpoint(op["template"]))
        need(
            identity not in endpoints
            and op["method"] in ("GET", "POST")
            and "?" not in op["template"]
            and op["access"] in ("none", "read", "transition"),
            "unexpected or duplicate operation",
        )
        endpoints.add(identity)
        outcomes = op["decisions"]
        need(type(outcomes) is dict and outcomes, "business outcomes required")
        observed = set()
        for name, position in outcomes.items():
            token(name)
            need(
                position in probes and position not in observed,
                "missing or repeated business sample",
            )
            observed.add(position)
        need(any(probes[p]["status"] == 200 for p in observed), "missing success probe")
        for key in observed.union(strings(op["boundaries"])):
            p = probes[key]
            need(
                not p["document"]
                and p["method"] == op["method"]
                and matches(op["template"], p["target"]),
                "probe targets a different operation",
            )
            if key in observed:
                need(
                    p["status"] == 200
                    or (400 <= p["status"] < 600 and type(p["body"].get("error")) is str),
                    "a pre-dispatch failure is not a business outcome",
                )
    return doc


def oracle(data):
    required = {"sdk.json", "intent.md", "owner.txt", "brief.md", "criteria.json", "checks.json"}
    need(
        required <= data.keys()
        and all(
            p in required or p.startswith(("base/", "training/", "evidence/", "definitions/"))
            for p in data
        ),
        "unrecognized or missing oracle inputs",
    )
    sdk = parse(data["sdk.json"])
    for k in ("sdkLockSha256", "cliSha256", "operatorSha256"):
        pin(sdk[k])
    need(
        text(data["intent.md"]).strip() and text(data["brief.md"]).strip(),
        "missing intent or brief",
    )
    target = digest(data["intent.md"])
    need(
        sdk["format"] == "proven.operator.sdk.v1" and sdk["intentSha256"] == target,
        "operator SDK identity or approved intent differs",
    )
    reviewer(data["owner.txt"], ROLES[0], target)
    group, probes = cases(data["checks.json"])
    doc = criteria(data["criteria.json"], probes)
    mode = TASKS[doc["task"]]
    need(
        (mode != "new") == any(p.startswith("base/") for p in data),
        "a supplied task needs a protected starting project",
    )
    need(
        (mode in ("proof", "body", "safety", "replay"))
        == any(p.startswith("definitions/") for p in data),
        "supplied full projects need independent definitions frozen with their original inputs",
    )
    for p in data:
        local(p)
        if p.startswith("training/"):
            need(
                p in ("training/AGENTS.md", "training/CLAUDE.md")
                or p.startswith(
                    ("training/.claude/skills/", "training/.agents/skills/", "training/skills/")
                ),
                "supplement may contain portable skills only",
            )
    return doc, sdk, group, probes
