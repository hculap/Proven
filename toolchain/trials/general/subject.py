"""Assemble pinned standalone operator packages. No verifier, launcher or implicit review."""

import time

from bindings import preserve_definitions, validate
from expectations import PROFILE, ROLES, line, oracle, reviewer
from sealed import digest, encode, fields, need, parse, pin, pins, sub
from session import application, frozen, snapshot, submit

DRAFT = sorted(
    (
        "api.toml",
        "policy/catalogue.json",
        "policy/bindings.json",
        "policy/documentation.json",
        "policy/unit.json",
        "specs/Contract.antt",
        "specs/Imports.antt",
        "specs/Models.antt",
        "specs/Preservation.antt",
        "specs/Witnesses.antt",
        "proofs/Lib.antt",
        "tests/caller.rt",
        "bodies/*.rt",
        "state/*.rt",
    )
)
SUPPLIED = ("proof", "body", "safety", "replay")
COMMANDS = ("check", "prove", "test", "mutate")


def directory(prefix, data):
    return {prefix + "/" + k: v for k, v in data.items()}


def supplement(project, app, base, definitions, checks, group, reviewed, editable):
    old = f"examples/{project}-base"
    current = f"examples/{project}"
    additions = reviewed["insertions"]
    rule = {
        "project": project,
        "profile": PROFILE,
        "baseline": current,
        "parents": [old] if additions else [],
        "added": additions,
        "publication": reviewed["publication"],
        "reference": f"references/{project}.json",
        "claims": f"claims/{project}.json",
        "tests": f"checks/{project}.json",
        "mutations": f"mutations/{project}.json",
        "required": [row["key"] for row in group.values()],
        "writable": editable,
        "operator": None,
        "b15": False,
    }
    return {
        f"reviews/{project}.json": encode(rule),
        rule["reference"]: definitions["reference.json"],
        rule["claims"]: definitions["claims.json"],
        rule["tests"]: checks,
        rule["mutations"]: definitions["mutations.json"],
        **{k: v for k, v in definitions.items() if k.startswith("clauses/")},
        **directory(current, app),
        **(directory(old, base) if additions else {}),
    }


def proposal(
    freeze_data,
    freeze_pin,
    mode,
    when,
    *,
    name=None,
    mcp=False,
    measurement=None,
    source_pin=None,
    measurement_pin=None,
    definitions=None,
    prior=None,
    prior_pin=None,
):
    raw, facts = frozen(freeze_data, freeze_pin)
    spec, sdk, group, probes = oracle(raw)
    need(
        type(when) is int and facts["frozenAtNs"] <= when <= time.time_ns(), "invalid staging time"
    )
    need(mode in ("development", "supplied", "project"), "unknown stage")
    before = mode != "project"
    need(
        before == (measurement is None)
        and before == (source_pin is None)
        and before == (measurement_pin is None)
        and before == (prior is None)
        and before == (prior_pin is None)
        and before == (name is not None),
        "wrong stage inputs",
    )
    baseline = sub(raw, "base/")
    fixed = facts["mode"] in SUPPLIED
    registered = sub(raw, "definitions/")
    logical = spec["project"]
    session = None
    editable = []
    inspected = None
    bundle = {}
    supplied_app = {}
    if mode == "development":
        need(not fixed and definitions is None, "diagnostics require a proposal-only task")
        logical += "-draft"
        editable = DRAFT
        kind = "development"
        definitions = {}
    else:
        if mode == "supplied":
            need(not mcp or facts["mode"] != "safety", "refusal task does not grant MCP execution")
            need(fixed and definitions is None and baseline, "not a pre-reviewed supplied project")
            app = baseline
            editable = spec["writable"]
            need(set(editable) <= app.keys(), "write grant names an absent input")
            # Initial supplied snapshots have no edits. Check change permission
            # against the already frozen slots, never an edited baseline.
            supplied_app = app
        else:
            need(not mcp, "post-trial evaluation grants no interactive access")
            app, session = submit(measurement, facts, raw, source_pin, measurement_pin)
            preapproval(
                freeze_data,
                freeze_pin,
                prior,
                prior_pin,
                parse(measurement["config.json"]),
                session,
            )
            session["planSha256"] = prior_pin
            need(session["end"] <= when, "cannot judge a running attempt")
            name = session["project"]
            supplied_app = app
        if fixed:
            need(definitions is None, "supplied project definitions were already frozen")
            definitions = registered
        else:
            need(definitions, "missing independent mappings and formulas")
            if facts["mode"] == "extension":
                preserve_definitions(
                    sub(raw, "evidence/predecessor/definitions/"), definitions, baseline
                )
        inspected = validate(
            app, baseline, spec, group, probes, definitions, supplied=mode == "supplied"
        )
        bundle = supplement(
            logical,
            # Only the pre-start supplied profile has an editable slot.
            # The post-start check above still compares to the original
            # baseline, but the new authority must bind exactly the submission.
            app,
            baseline,
            definitions,
            raw["checks.json"],
            group,
            inspected,
            editable,
        )
        kind = "extension" if inspected["insertions"] else "new"
    permitted = [] if not mcp else (["check"] if mode == "development" else list(COMMANDS))
    scope = {
        "format": "proven.scope.v1",
        "id": logical,
        "project": logical,
        "profile": PROFILE,
        "kind": kind,
        "rules": f"reviews/{logical}.json",
        "files": pins(bundle),
        "sdkLockSha256": sdk["sdkLockSha256"],
        "cliSha256": sdk["cliSha256"],
        "intentSha256": facts["intentSha256"],
        "editable": editable,
        "mcp": permitted,
        "timeoutSeconds": spec["timeoutSeconds"],
    }
    stage = {
        "format": "proven.judging.proposal.v1",
        "mode": mode,
        "application": application(name),
        "project": logical,
        "task": facts["task"],
        "createdAtNs": when,
        "scopeSha256": digest(encode(scope)),
        "sdkSha256": facts["sdkSha256"],
        "ownerSha256": digest(raw["owner.txt"]),
        "freezeSha256": freeze_pin,
        "session": session,
        "priorSha256": prior_pin,
        "definitions": pins(definitions),
        "sourceFiles": pins(supplied_app),
        "review": inspected,
        "status": "UNREVIEWED",
        "changes": "bounded" if editable else "exact",
        "grant": None,
    }
    package = {
        "proposal.json": encode(stage),
        "scope/scope.json": encode(scope),
        "owner.txt": raw["owner.txt"],
        **directory("scope/bundle", bundle),
        **directory("project", supplied_app),
        **directory("definitions", definitions),
    }
    if measurement:
        package.update(directory("measurement", measurement))
        package.update(directory("prior", prior))
    return package


def verify_stage(data, expected, freeze_data, freeze_pin):
    need(digest(data["proposal.json"]) == pin(expected), "different proposal")
    row = parse(data["proposal.json"])
    before = row["mode"] != "project"
    fixed = parse(freeze_data["freeze.json"])["mode"] in SUPPLIED
    repeated = proposal(
        freeze_data,
        freeze_pin,
        row["mode"],
        row["createdAtNs"],
        name=row["application"] if before else None,
        mcp=bool(parse(data["scope/scope.json"])["mcp"]),
        measurement=sub(data, "measurement/") if not before else None,
        source_pin=None if before else row["session"]["source"],
        measurement_pin=None if before else row["session"]["measurementSha256"],
        definitions=None if fixed or before else sub(data, "definitions/"),
        prior=None if before else sub(data, "prior/"),
        prior_pin=row["priorSha256"],
    )
    need(repeated == data, "changed application, authority, tests or review material")
    return row


def decision(votes, owner, scope, stage, stage_pin, when):
    fields(votes, "execution.txt verification.txt", "reviewer documents")
    names = set()
    times = []
    files = {"owner.txt": owner, **votes}
    records = {}
    for role, filename in zip(ROLES, ("owner.txt", "verification.txt", "execution.txt")):
        raw = files[filename]
        target = scope["intentSha256"] if role == "domainOwner" else stage["scopeSha256"]
        name = reviewer(raw, role, target)
        need(name.casefold() not in names, "reviewers must be independent")
        names.add(name.casefold())
        if role != "domainOwner":
            timestamp = line(raw, "reviewedAtNs")
            need(
                timestamp.isascii() and timestamp.isdecimal() and str(int(timestamp)) == timestamp,
                "invalid review timestamp",
            )
            times.append(int(timestamp))
            for key, expected in [
                ("proposal", stage_pin),
                ("freeze", stage["freezeSha256"]),
                ("sdk", stage["sdkSha256"]),
                ("changes", stage["changes"]),
                ("mode", stage["mode"]),
            ]:
                need(line(raw, key) == expected, "unrelated review subject")
            need(line(raw, "review"), "review rationale required")
        records[role] = {"reviewer": name, "evidence": filename, "sha256": digest(raw)}
    need(
        stage["createdAtNs"] <= min(times) <= max(times) <= when <= time.time_ns(),
        "invalid review chronology",
    )
    return {
        "format": "proven.review.v1",
        "scopeSha256": stage["scopeSha256"],
        "projectPath": "/work/guest/" + stage["application"],
        "changes": stage["changes"],
        "reviewedAtNs": max(times),
        "frozenAtNs": when,
        "trialStartNs": None,
        **records,
    }


def seal(data, stage_pin, freeze_data, freeze_pin, votes, vote_pin, when):
    row = verify_stage(data, stage_pin, freeze_data, freeze_pin)
    need(digest(encode(pins(votes))) == pin(vote_pin), "reviewer document mismatch")
    scope = parse(data["scope/scope.json"])
    signed = decision(votes, data["owner.txt"], scope, row, stage_pin, when)
    review = encode(signed)
    supplied = sub(data, "project/")
    plan = {
        "format": "proven.judging.plan.v1",
        "mode": row["mode"],
        "profile": "operator",
        "project": row["application"],
        "projectPath": signed["projectPath"],
        "identity": row["project"],
        "task": row["task"],
        "sdkSha256": row["sdkSha256"],
        "scopeSha256": row["scopeSha256"],
        "freezeSha256": freeze_pin,
        "proposalSha256": stage_pin,
        "reviewSha256": digest(review),
        "votesSha256": vote_pin,
        "frozenAtNs": when,
        "sourceFiles": pins(supplied),
        "source": snapshot(supplied) if supplied else None,
        "session": row["session"],
        "priorSha256": row["priorSha256"],
        "changes": row["changes"],
        "editable": scope["editable"],
        "mcp": scope["mcp"],
        "developmentOnly": row["mode"] == "development",
        "grant": None,
        "assessment": "NOT_ASSESSED",
    }
    return {
        "plan.json": encode(plan),
        "proposal.json": data["proposal.json"],
        "sdk.json": encode(parse(freeze_data["inputs/sdk.json"])),
        **directory("scope", sub(data, "scope/")),
        **directory("review", {"owner.txt": data["owner.txt"], **votes, "review.json": review}),
        **directory("project", supplied),
    }


def preapproval(freeze_data, freeze_pin, prior, expected, config, attempt):
    """Precisely replay the pre-start package. A post-trial vote cannot replace it."""
    need(
        digest(prior["plan.json"]) == pin(expected) == config["planSha256"],
        "different pre-start plan",
    )
    approved = parse(prior["plan.json"])
    staged = parse(prior["proposal.json"])
    facts = parse(freeze_data["freeze.json"])
    mode = "supplied" if facts["mode"] in SUPPLIED else "development"
    path = config["approvalPath"]
    need(
        approved["mode"] == staged["mode"] == mode
        and approved["session"] is None
        and approved["priorSha256"] is None
        and approved["freezeSha256"] == freeze_pin
        and approved["task"] == config["task"]
        and approved["project"] == config["project"]
        and approved["sdkSha256"] == attempt["sdkSha256"]
        and config["sdk"]["signed"] is True
        and config["profile"] == "operator"
        and config["start"] == ("empty" if facts["mode"] == "new" else "supplied")
        and config["scopeSha256"] == approved["scopeSha256"]
        and config["reviewSha256"] == approved["reviewSha256"]
        and path.startswith("docs/")
        and all(v not in ("", ".", "..") for v in path.split("/"))
        and facts["frozenAtNs"]
        <= staged["createdAtNs"]
        <= approved["frozenAtNs"]
        < attempt["start"],
        "trial does not match the preapproved scope, SDK, or timing",
    )
    proposal_data = proposal(
        freeze_data,
        freeze_pin,
        mode,
        staged["createdAtNs"],
        name=config["project"],
        mcp=bool(approved["mcp"]),
    )
    votes = {k: prior["review/" + k] for k in ("execution.txt", "verification.txt")}
    repeated = seal(
        proposal_data,
        approved["proposalSha256"],
        freeze_data,
        freeze_pin,
        votes,
        approved["votesSha256"],
        approved["frozenAtNs"],
    )
    need(prior == repeated, "preapproved plan, review or input differs")
