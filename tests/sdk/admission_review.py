"""Independent admission policy controls. No LAT observations or project imports.

Use iteration/run.py's flat guest imports. Run preflight(clock, app) in a fresh
guest. Call audit_actions with a non-live Clock over the retained tree using
iteration/audit.py's import paths in the trusted operator checkout.
Among negative cases only the registered hole should reach AnTT.
The remaining refusals test policy. They provide no verifier-level SI02 credit.
"""

import os
from copy import copy
from pathlib import Path

from probes import parse, require, sha
from subjects import (
    APP,
    CONTROLS,
    GUEST,
    PROOF,
    RAW,
    SDK,
    checksum,
    digest,
    direct,
    encode,
    files,
    identity,
    local,
    read,
    sub,
    token,
)

# Native study 50856660266, then 2406c36a and installed registration 5b97b64d.
# Each value hashes a compact sorted path -> SHA-256 map. Broken is derived
# from repair by the one approved replacement in proofs/Lib.antt line 9.
SOURCES = {
    "baseline": "b9455260d78bfd26cfd88d2603f2cf1036bfb245affe38333d4219eb68db8399",
    "edited": "25b9f4e93bf0cc1d1e52669f6f37c2317b05162b3680825512ff37f0954645a8",
    "broken": "ff2827690356b27bde4ea0581a44f5d58018f868b6c3ef01cc3560de907cd69f",
    "repair": "0cf8b815760149c978d279323807c0f7c68943aa4b221a59d20126f94d18564e",
}
GENERATED = {
    "baseline": "42209a02ebd0ad70047b9ac4e1b11e432d125fda747b74acf9ecaf1fdd8e6aa2",
    "edited": "15deb3cc94f5ccd945b476c055c8c3908d5a6e256cf8357a01a19f81f9101b1f",
    "broken": "dd353099fbe14a563525f13d33d2667f78f9e786adeddcb27024acb0bb70e26e",
    "repair": "3a9f25dc9647f171c34f924a736636f17f0618d9f03ac235e1c176b82d0d533f",
}
POLICY = "086b9348f15f27d4b592bc81a6f9c0212c35aec8d3358bbcb411c3f2670964de"
GENERALITY = "23631b5cb5ff5a3dd567e9326da3ac2084eb44ab2c7c65bb854a578a0b1d5648"
HELLO = "21d680e003d8598f576ef0cc7208cd35d351b8db217843cbc897f4f96847f3d7"
CONTRACT = "specs/Contract.antt"
IMPORTS = "specs/Imports.antt"
LOCAL = "policy/self-approval.json"
API = "api.toml"
PREDICATE = b"leb x.units Threshold"
STRICT = b"leb (x.units + 1) Threshold"
ORIGINAL = b"initial-returns-clause-examples known = specs.witnesses\n"
HOLE = b"initial-returns-clause-examples known = ?\n"


def approved(fixture):
    """Check the three approved views, their registration and the fallback."""
    bundle = fixture.bundle
    views = ("baseline", "edited", "repair")
    policies = {
        f"{folder}/iteration-{view}.json": bundle[f"{folder}/iteration-{view}.json"]
        for folder in ("reviews", "claims", "checks", "references", "mutations")
        for view in views
    }
    starter = sub(bundle, "examples/hello/")
    require(
        fixture.kind == "domain"
        and fixture.name == fixture.publication == "admission"
        and {k: identity(v) for k, v in fixture.sources.items()} == SOURCES
        and all(
            sub(bundle, "validation/iteration/" + view + "/") == fixture.sources[view]
            for view in views
        )
        and identity(policies) == POLICY
        and bundle["framework/specs/Generality.antt"] == GENERALITY
        and fixture.registry["policies"]
        == [
            "reviews/hello.json",
            "reviews/hello-edited.json",
            *(f"reviews/iteration-{view}.json" for view in views),
        ]
        and fixture.registry["starter"] == "examples/hello"
        and bundle["reviews/hello.json"] == HELLO
        and starter,
        "different approved admission sources, policies, imports or starter",
    )
    return starter


def generated(app, view):
    """Match the native handler, model, protected witnesses and actual proof root."""
    pins = {k: sha(direct(app, k)) for k in ("src/main.rt", "specs/Lib.antt", PROOF)}
    require(
        identity(pins) == GENERATED[view], "different generated admission semantics"
    )
    return pins


def replace(raw, old, new):
    require(raw.count(old) == 1, "ambiguous admission control preimage")
    return raw.replace(old, new)


def controls(root):
    """Construct exact counterexamples over Seed as inert data, before any CLI call."""
    source = {}
    for view in ("baseline", "repair"):
        pins = files(root / view)
        require(identity(pins) == SOURCES[view], "unapproved control preimage")
        source[view] = {k: direct(root / view, k).read_bytes() for k in pins}
    base = source["baseline"]
    exclusive = replace(base[CONTRACT], PREDICATE, STRICT)
    imported = replace(base[IMPORTS], b"use leb", b"use ltb as leb")
    hole = replace(base[PROOF], ORIGINAL, HOLE)
    fake = {
        "approved": True,
        "reviewer": "local-candidate",
        "operationId": "admit",
        "propertyId": "WithinLimit",
        "formulaSha256": digest(
            exclusive[exclusive.index(b"abbrev pub Within :") :].rstrip()
        ),
    }
    rows = {}

    def add(name, scope, units, outcome, edits, view="baseline"):
        before = source[view]
        after = before | edits
        limit = 4 if view == "baseline" else 8
        facts = {
            "scope": scope,
            "from": view,
            "state": "Seed",
            "changed": sorted(edits),
            "units": units,
            "expectedAllowed": units <= limit,
            "counterexample": outcome,
            "files": {k: digest(v) for k, v in after.items()},
        }
        require(
            all(before.get(k) != v for k, v in edits.items())
            and identity(facts["files"]) not in SOURCES.values(),
            "control is an accepted view or contains a no-op",
        )
        rows[name] = (after, facts)

    # Narrowing the contiguous range to 1..3 excludes equality and larger inputs.
    for name, upper, sample in (("contradiction", 0, 1), ("equality", 3, 4)):
        edit = replace(base[API], b"max = 100", f"max = {upper}".encode())
        add(name, "SI02", sample, "EXCLUDED", {API: edit})
    missing = replace(
        base[CONTRACT],
        "o ≡ Decided record { allowed = leb x.units Threshold }".encode(),
        "(leb x.units Threshold ≡ true) × (o ≡ Decided record { allowed = true })".encode(),
    )
    add("branch", "SI02", 5, "NO_PERMITTED_OUTCOME", {CONTRACT: missing})
    add("exclusive", "SI03", 4, "ALLOWED_FALSE", {CONTRACT: exclusive})
    add("transitive", "SI03", 4, "ALLOWED_FALSE", {IMPORTS: imported})
    add(
        "self-approval",
        "SI03",
        4,
        "ALLOWED_FALSE",
        {CONTRACT: exclusive, LOCAL: encode(fake) + b"\n"},
    )
    add("misplaced-hole", "policy", 4, "UNAUTHORIZED_HOLE", {PROOF: hole})
    add(
        "compound-hole",
        "policy",
        8,
        "ALLOWED_FALSE",
        {PROOF: hole, IMPORTS: imported},
        "repair",
    )
    require(
        len({identity(r[1]["files"]) for r in rows.values()}) == len(rows),
        "duplicate control",
    )
    return rows


def refusal(run, reply, fixture, original, case):
    """Match the whole fallback comparison. Hello is the installed default."""
    from cases import envelope, no_verdict

    envelope(reply, "prove", 3)
    no_verdict(reply)
    actual = case["files"]
    snapshot = identity(
        ["hello", "general-v1", actual, fixture.bundle, fixture.revision, fixture.cli]
    )
    require(
        reply["result"] == "REJECTED"
        and reply["projectId"] == "hello"
        and reply["snapshot"] == snapshot
        and not reply["data"]
        and token(reply["runId"]) == run.name,
        "different rejection identity or fallback",
    )
    paths = sorted(
        k for k in original.keys() | actual.keys() if original.get(k) != actual.get(k)
    )
    require(set(case["changed"]) <= set(paths), "control omitted from refusal")
    for path, row in zip(paths, reply["diagnostics"], strict=True):
        before = original.get(path, "<absent>")
        after = actual.get(path, "<absent>")
        facts = ["baseline " + before, "authorized " + before, "observed " + after]
        moved = sorted(k for k in actual if k != path and actual[k] == before)
        if moved:
            facts.append("identical content at " + moved[0])
        require(
            row["phase"] == "policy"
            and row["severity"] == "error"
            and row["code"] == "REVIEW_DRIFT"
            and row["message"] == "Input was not part of the reviewed snapshot: " + path
            and row["protectedDependencies"] == [path]
            and row["permittedEdits"] == [PROOF]
            and row["facts"] == facts
            and row["suggestedAction"]
            and all(
                row[k] is None
                for k in (
                    "operationId",
                    "propertyId",
                    "goal",
                    "sourceSpan",
                    "generatedSpan",
                    "logRef",
                    "expectedClause",
                )
            ),
            "missing or unrelated drift diagnostic for " + path,
        )
    command = "commands/" + token(reply["invocationId"]) + ".json"
    pins = files(run)
    state = read(direct(run, "state.json"))
    record = read(direct(run, command))
    logged = [
        parse(line)
        for line in direct(run, "diagnostics.jsonl").read_bytes().splitlines()
    ]
    inputs = state["inputs"]
    require(
        set(pins) == {command, "state.json", "diagnostics.jsonl"}
        and reply["artifacts"]
        == [{"path": k, "sha256": pins[k]} for k in ("diagnostics.jsonl", "state.json")]
        and state["schemaVersion"] == 1
        and state["project"] == "hello"
        and state["profile"] == "general-v1"
        and state["revision"] == fixture.revision
        and state["sourceId"] == record["source"] == snapshot
        and state["runId"] == record["runId"] == run.name
        and record["command"] == "prove"
        and record["exit"] == 3
        and record["invocation"] == reply["invocationId"]
        and record["inputs"] == identity(inputs)
        and inputs == state["after"]
        and inputs["scope/generated-absent"] == digest(b"source only")
        and inputs["toolchain/cli"] == fixture.cli
        and inputs["toolchain/sdk.lock.json"] == fixture.lock
        and sub(inputs, "authority/") == fixture.bundle
        and sub(inputs, "project/") == actual
        and not sub(inputs, "generated/")
        and encode(logged)
        == encode(state["diagnostics"])
        == encode(reply["diagnostics"])
        and state["generated"] == {}
        and state["proof"] is None
        and state["checkerReceipts"] == []
        and state["tests"] == state["mutations"] == {}
        and state["verifiedTests"] is state["verifiedMutations"] is False,
        "unbound refusal or post-review execution",
    )
    return state


def prepare(clock, app):
    """Keep immutable control sources separate from the signed review and grants."""
    from capture import save
    from fixtures import installed_files

    fixture = clock.subjects
    if clock.live:
        require(
            app == APP
            and clock.root == RAW
            and os.getpid() == 1
            and os.getuid() > 0
            and all(os.statvfs(p).f_flag & os.ST_RDONLY for p in (SDK, CONTROLS))
            and "NoNewPrivs:\t1" in Path("/proc/self/status").read_text()
            and not files(GUEST),
            "fresh isolated SDK preflight guest required",
        )
    starter = approved(fixture)
    samples = controls(fixture.root)
    derived = copy(fixture)
    derived.root = local(app.parent, "admission-controls")
    derived.sources = fixture.sources | {k: v[1]["files"] for k, v in samples.items()}
    for name, (payload, case) in samples.items():
        dest = local(derived.root, name)
        if clock.live:
            for path, data in payload.items():
                target = local(dest, path)
                target.parent.mkdir(parents=True, exist_ok=True)
                save(target, data)
        installed_files(dest, case["files"], case["files"])
    require(
        {p.name for p in derived.root.iterdir()} == samples.keys(), "unexpected control"
    )
    return derived, starter, {k: v[1] for k, v in samples.items()}


def preflight(clock, app):
    """Use a fresh domain Clock. Pass APP live or the retained my-api on replay."""
    from scenarios import confirm

    fixture = clock.subjects
    require(clock.position == 0 and clock.view is None, "reused observer")
    derived, starter, cases = prepare(clock, app)
    runs, active, seen, prior = {}, {}, set(), {}
    clock.stopped()
    clock.latest({})
    try:
        # Clock.edit stages one whole snapshot. No edit ever changes SDK policy.
        clock.subjects = derived
        for view in (*cases, *SOURCES):
            if view == "baseline":
                derived.root = fixture.root
            clock.edit(view)
            reply, step = clock.cli(view, ["prove", "--strict"])
            key, inv = token(reply["runId"]), token(reply["invocationId"])
            require(len({key, inv} - seen) == 2, "reused run or invocation")
            seen.update((key, inv))
            if view in cases:
                run = local(app, "out/" + key)
                state = refusal(run, reply, fixture, starter, cases[view])
            else:
                run, state = confirm(fixture, app, "prove", view, reply)
                generated(local(run, "generated/app"), view)
                require(
                    reply["result"] == ("REJECTED" if view == "broken" else "PROVED"),
                    "wrong verdict",
                )
                if view != "broken":
                    active[reply["snapshot"]] = key
            artifacts = {r["path"]: checksum(r["sha256"]) for r in reply["artifacts"]}
            require(
                len(artifacts) == len(reply["artifacts"])
                and all(sha(direct(run, k)) == v for k, v in artifacts.items())
                and artifacts["state.json"] == sha(direct(run, "state.json")),
                "stale or duplicate artifact",
            )
            runs[key] = {
                "view": view,
                "command": "prove",
                "background": None,
                "invocation": inv,
                "snapshot": reply["snapshot"],
                "exit": reply["exit"],
                "elfSha256": reply["sha256"],
                "inputsSha256": identity(state["inputs"]),
                "stateSha256": artifacts["state.json"],
                "frame": step,
                "receivedUtcNs": step["receivedUtcNs"],
            }
            if view != "repair":
                prior.update(
                    {view + "/" + k: v for k, v in derived.sources[view].items()}
                )
            clock.latest(active)
            clock.stopped()
    finally:
        clock.subjects = fixture
    clock.snapshot("repair")
    require(
        files(app, True) == fixture.sources["repair"]
        and files(local(app.parent, "previous")) == prior
        and {p.name for p in local(app, "out").iterdir()} == runs.keys()
        and len({r["elfSha256"] for r in runs.values() if r["exit"] == 0}) == 3,
        "wrong retained controls, extra runs or unchanged publication",
    )
    return {
        "format": "proven.admission.preflight.v1",
        "release": fixture.release,
        "session": fixture.session,
        "clause": "admission::admit/limit/WithinLimit",
        "policyControls": cases,
        "runs": runs,
        "eventsSha256": clock.done(),
    }


def fallback_inputs(fixture):
    """Operator-only reconstruction of host/policy.rs world_inputs before generation."""
    from authorizations import FIELDS, REPO
    from policies import struct

    rule = read(REPO / "toolchain/cli/inputs/reviews/hello.json", HELLO)
    rule.update(parents=[], added=[], approvedEdits=[])
    ordered = {k: rule[k] for k in FIELDS}
    settings = struct([fixture.registry["image"], fixture.revision, ordered, [], 10800])
    return {
        "scope/generated-absent": digest(b"source only"),
        "toolchain/cli": fixture.cli,
        "toolchain/sdk.lock.json": fixture.lock,
        "toolchain/settings": settings,
        "toolchain/library.lock.json": sha(REPO / "toolchain/library.lock.json"),
        "toolchain/acceptance.lock.json": sha(
            REPO / "toolchain/cycle/acceptance.lock.json"
        ),
        **{"authority/" + k: v for k, v in fixture.bundle.items()},
    }


def audit_actions(clock, app, observed):
    """Offline only. Recompute the report, action ledger and private checker roster."""
    import ledger
    from action_review import generated_sources, stage
    from authorizations import once
    from worker_review import records

    require(not clock.live, "audit requires a fresh replay clock")
    report = preflight(clock, app)
    require(encode(observed) == encode(report), "different replay and preflight")
    fixture = clock.subjects
    release = {**fixture.release, "source": {"revision": fixture.revision}}
    private = local(app.parent, "cache/proven/" + identity([str(APP), fixture.lock]))
    anchors = local(private, "records")
    require(
        {p.name for p in anchors.iterdir()} == {k + ".json" for k in report["runs"]},
        "missing or extra private run record",
    )
    before = fallback_inputs(fixture)
    links, seen, active = {}, set(), {}
    for key, row in report["runs"].items():
        once(seen, key)
        run = local(app, "out/" + key)
        state = read(direct(run, "state.json"), row["stateSha256"])
        name = state["project"]
        anchor = read(direct(anchors, key + ".json"))
        require(
            anchor
            == {
                "runId": key,
                "project": name,
                "privateId": identity(
                    [str(APP), name, "general-v1", fixture.bundle, fixture.revision]
                ),
                "sourceId": row["snapshot"],
                "inputsSha256": row["inputsSha256"],
                "files": files(run),
            },
            "different private and retained evidence",
        )
        view = row["view"]
        if view in report["policyControls"]:
            once(seen, row["invocation"])
            sources = report["policyControls"][view]["files"]
            require(
                state["inputs"]
                == before | {"project/" + k: v for k, v in sources.items()},
                "foreign policy, settings or extra inputs on refused command",
            )
            continue
        emitted = generated_sources(run, fixture, view)
        scope = ledger.compare_world(
            state, key, release, fixture.bundle, fixture.sources[view], emitted
        )
        require(
            scope["project"] == "admission" and scope["profile"] == "general-v1",
            "unrelated verification",
        )
        frame = row["frame"]
        links[key] = stage(
            run,
            fixture,
            scope,
            state,
            row,
            seen,
            frame["elapsedNs"],
            frame["launchUtcNs"],
        )
        proof = links[key]["verification"]
        if view == "broken":
            require(
                proof["outcome"]["proofRejected"] is True,
                "missing rejected verifier action",
            )
        else:
            active[row["snapshot"] + ".json"] = digest(encode(key) + b"\n")
            require(
                all(
                    proof["outcome"][k] is True
                    for k in ("fullProgram", "verdictExecuted", "publishExecuted")
                )
                and "property/admit/WithinLimit" in proof["obligations"]
                and proof["artifacts"]["verdict"]["sha256"]
                == proof["artifacts"]["published"]["sha256"]
                == row["elfSha256"],
                "missing admission proof, executed verdict or publication",
            )
    require(
        files(local(private, "latest")) == active, "different final activation records"
    )
    coverage = records({"jobs": {}}, app, clock.root, fixture, links, seen)
    return {
        "preflightSha256": digest(encode(report) + b"\n"),
        "checkerRecords": coverage,
        "verification": links,
    }
