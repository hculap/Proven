"""Reconstruct the checker operation at each step from the fixed installed exercise."""

import itertools
from pathlib import Path
from types import SimpleNamespace

from decision.audit import (
    CHECKER,
    INPUT,
    Archive,
    Profile,
    build_tail,
    decode,
    spawned,
    successful_frame,
)
from decision.audit import identity as ordered_hash
from probes import require, sha
from subjects import (
    APP,
    PROOF,
    checksum,
    digest,
    direct,
    files,
    identity,
    local,
    read,
    token,
)

REPO = Path(__file__).absolute().parents[3]
FIELDS = [
    "project",
    "profile",
    "baseline",
    "parents",
    "added",
    "publication",
    "reference",
    "writable",
    "approvedEdits",
    "required",
    "b15",
    "tests",
    "mutations",
    "claims",
    "operator",
]
TRACE = {
    "session.json",
    "invocation.json",
    "identities.json",
    "process.json",
    "stdin",
    "stdout",
    "stderr",
}


def protected_nodes(subjects, review, rule):
    """Use the independent decision audit's operation model with installed inputs."""

    def raw(key):
        if key.startswith(INPUT):
            rel = key.removeprefix(INPUT)
            data = direct(REPO / INPUT, rel).read_bytes()
            pin = subjects.bundle[rel]
        else:
            rel = key.removeprefix(rule["baseline"] + "/")
            edits = subjects.fixture["edit"]
            if rel in edits and review.view != "starter":
                data = edits[rel]["text"].encode()
            else:
                data = direct(REPO / "examples/hello", rel).read_bytes()
            pin = review.source[rel]
        require(digest(data) == pin, "different protected input " + key)
        return data

    model = SimpleNamespace(
        project="hello",
        rule=rule,
        source=review.source,
        trust=review.trust,
        files=subjects.bundle,
        claims=decode(raw(INPUT + rule["claims"]))["properties"],
        host=SimpleNamespace(src=SimpleNamespace(raw=raw, files=set())),
    )
    return Profile.obligations(model)


def once(seen, value):
    require(value and value not in seen, "absent or replayed identity")
    seen.add(value)


class Review:
    """Derive the source-only scope even for a stopped job with no generated tree."""

    def __init__(self, subjects, documents, view, granted):
        name = "hello" if view in ("starter", "stale") else "hello-edited"
        path = f"reviews/{name}.json"
        rule = read(direct(REPO / "toolchain/cli/inputs", path), subjects.bundle[path])
        complete = {
            "parents": [],
            "added": [],
            "approvedEdits": [],
            "operator": None,
            **rule,
        }
        require(
            set(complete) == set(FIELDS) and rule["writable"] == [PROOF],
            "different policy",
        )
        rule = {k: complete[k] for k in FIELDS}
        registry = read(
            direct(documents, "projects.json"), subjects.bundle["projects.json"]
        )
        bundle = dict(sorted(subjects.bundle.items()))
        capabilities = ["check"] if granted else []
        # The signed Review record has field order. BTreeMaps use sorted keys.
        self.cli = subjects.cli
        self.bundle = subjects.bundle
        self.upstream = subjects.plan["cacheSha256"]
        self.lock = subjects.release["sdkLockSha256"]
        self.authority = subjects.grants[view] if granted else self.lock
        self.source = subjects.sources[view]
        self.view = view
        self.settings = ordered_hash(
            [registry["image"], subjects.revision, rule, capabilities, 10800],
            sort=False,
        )
        library = sha(REPO / "toolchain/library.lock.json")
        self.before = {
            "toolchain/cli": self.cli,
            "toolchain/sdk.lock.json": self.lock,
            "toolchain/library.lock.json": library,
            "toolchain/acceptance.lock.json": sha(
                REPO / "toolchain/cycle/acceptance.lock.json"
            ),
            "toolchain/settings": self.settings,
            **{"project/" + k: v for k, v in self.source.items()},
            **{"authority/" + k: v for k, v in bundle.items()},
            "scope/generated-absent": digest(b"source only"),
        }
        self.revision = subjects.revision
        self.classes = {
            "artifacts": "execute",
            "evidence": "execute",
            "service": "execute",
            "authority": "read",
        }
        self.classes.update(
            {"source/" + k: "proof" if k == PROOF else "read" for k in self.source}
        )
        protected = {k: v for k, v in self.source.items() if k != PROOF}
        self.trust = {
            "project": "hello",
            "profile": "general-v1",
            "checker": CHECKER["binding"],
            "scheme": "standalone",
            "transport": "native",
            "overlay": "frozen",
            "policy": ordered_hash([rule, bundle], sort=False),
            "specification": identity([protected, bundle, []]),
            "permissions": identity([self.classes, capabilities]),
            "roots": identity([self.cli, self.lock, library]),
        }
        self.nodes = protected_nodes(subjects, self, rule)

    def scope(self, key):
        return {
            "run": token(key),
            "project": "hello",
            "profile": "general-v1",
            "revision": self.revision,
            "inputs": identity(self.before),
        }

    def rights(self, stage):
        effect = "read" if stage == "display" else "execute"
        fields = [("service", effect), ("authority", "read")]
        fields += [("source/" + k, "read") for k in sorted(self.source)]
        fields += [("evidence", effect), ("artifacts", effect)]
        if stage == "authorize" and self.view == "broken":
            fields.append(("source/" + PROOF, "proof"))
        return [{"target": name, "access": kind} for name, kind in fields]

    def world(self, record):
        require(
            record
            == {
                "trust": self.trust,
                "classes": self.classes,
                "insertions": [],
                "extra": [1001, 1002, 1003],
                "protected": self.nodes,
            },
            "unrelated reviewed Hello universe",
        )


def step(review, scope, command, variant, label, invocation, mcp=False):
    stage = {"publish-checked-program": "prove", "read": "display"}.get(
        label, "authorize"
    )
    caller = "local-mcp" if mcp else "local-cli"
    if invocation is None:
        require(
            stage == "display",
            "only a refused background read may lack caller attribution",
        )
    action = {
        "caller": identity([caller, review.cli, token(invocation)])
        if invocation is not None
        else None,
        "command": identity(
            [command, variant, stage, label, str(APP), scope["run"], review.authority]
        ),
        "primary": "service",
    }
    return {"stage": stage, "scope": scope, "step": label, "action": action}


def sequence(review, scope, observation, submission=None):
    """The two submit/generate and check/build pairs each have equal inputs."""
    key = scope["run"]
    initial = review.scope(key)
    command = observation["command"]
    mcp = False
    expected = []
    if submission is not None:
        expected.append(
            step(
                review,
                initial,
                "prove",
                "Background { action: Start }",
                "background-submit",
                submission["invocation"],
            )
        )
        variant = 'Background { action: Worker("' + key + '") }'
        invocation = observation["background"]["workerInvocationId"]
        if invocation is None:
            require(observation.get("stopped"), "unclaimed completed job")
            return expected
    else:
        invocation = observation["invocation"]
        if command == "check":
            mcp = observation["file"].endswith("/check.output")
            variant = (
                'Check { only: Some("initial") }'
                if observation["only"]
                else "Check { only: None }"
            )
        else:
            variant = {"build": "Build", "dev": "Dev"}[command]
    expected.append(
        step(review, initial, command, variant, "generate", invocation, mcp)
    )
    if command in ("check", "prove"):
        expected.append(step(review, scope, command, variant, "check", invocation, mcp))
        if command == "check" or observation["exit"]:
            return expected
    expected.append(step(review, scope, command, variant, "build", invocation))
    if not observation["exit"] and not observation.get("stopped"):
        expected.append(
            step(review, scope, command, variant, "publish-checked-program", invocation)
        )
    return expected


def actions(actual, expected, stopped):
    require(
        (0 < len(actual) <= len(expected) if stopped else len(actual) == len(expected))
        and all(row == expected[i] for i, row in enumerate(actual)),
        "missing, reordered or substituted action",
    )


def binding(auth, proposal, expected, *, stale_scope=None):
    require(
        auth["stage"] == proposal["stage"] == expected["stage"]
        and auth["action"] == proposal["action"] == expected["action"]
        and auth["live"] == auth["reviewed"] == expected["scope"]
        and proposal["scope"] == (stale_scope or expected["scope"]),
        "different checker stage, action, caller or inputs",
    )
    return {
        "stage": proposal["stage"],
        "scope": proposal["scope"],
        "action": proposal["action"],
    }


def transcript(gate, review, expected, seen, exported=None, *, stale=None):
    """Require the consumed invocation, not merely a pair of equal action fields."""
    stage = expected["stage"]
    final = read(direct(gate, "final.json"))
    challenge = final["challenge"]
    number = challenge["request"]
    # ledger.verify_run verifies and reserves the publication challenge.
    if stage != "prove":
        for n in (number, challenge["nonce"]):
            require(type(n) is int and 0 < n < 2**64, "invalid checker challenge")
            once(seen, n)
    require(gate.name == str(number), "wrong request path")
    table = files(gate)
    record = table.pop("final.json")
    if exported is not None:
        table.pop("receipt.json")
    receipt = {
        "stage": stage,
        "checker": CHECKER["binding"],
        "record": record,
        "challenge": challenge,
        "invocation": table["invocation.json"],
    }
    denial = (
        {
            "request": number,
            "kind": {"cause": "refused", "reason": "authority"},
            "message": "checker refused the requested stage",
        }
        if stale
        else None
    )
    require(
        (exported is None or exported == receipt)
        and table.keys() == TRACE
        and final["files"] == table
        and final["failure"] == denial
        and final["status"] == ("refused" if stale else "consumed"),
        "different or unconsumed receipt",
    )
    session = read(gate / "session.json")
    process = read(gate / "process.json")
    invocation = read(gate / "invocation.json")
    auth, proposal = invocation["authority"], invocation["proposal"]
    review.world(auth["baseline"])
    ids = decode((gate / "identities.json").read_bytes())
    if stale:
        # A refusal raises a diagnostic before Reply receives an invocation ID.
        # This path can only establish a negative display decision.
        from private_jobs import refused_frame

        require(
            stage == "display" and exported is None and gate.name == stale["request"],
            "different stale status call",
        )
        acted = expected["action"].copy()
        if acted["caller"] is None:
            acted["caller"] = checksum(auth["action"]["caller"])
        actual = binding(
            auth,
            proposal,
            expected | {"action": acted},
            stale_scope=stale["review"].scope(auth["live"]["run"]),
        )
        require(
            auth["live"]
            != proposal["scope"]
            == stale["review"].scope(auth["live"]["run"]),
            "expected the modified dependency scope",
        )
        stale["review"].world(proposal["measured"])
        source, reply = refused_frame(invocation, ids, challenge)
    else:
        checksum(expected["action"]["caller"])
        actual = binding(auth, proposal, expected)
        require(
            auth["baseline"] == proposal["measured"],
            "checker measured a different world",
        )
        source, reply = successful_frame(invocation, ids, challenge)
    require(
        session["challenge"] == challenge
        and session["stage"] == stage
        and session["version"] == 1
        and session["checker"] == CHECKER
        and session["timeoutMicros"] == 30_000_000
        and type(session["operatorUnixMicros"]) is int
        and session["operatorUnixMicros"] > 0
        and auth["active"] is True
        and auth["isolated"] is True
        and auth["grant"] == review.trust
        and auth["rights"] == proposal["effects"] == review.rights(stage)
        and (
            stage == "prove"
            or invocation["trusted"] == invocation["observed"] == {"shape": "preflight"}
        ),
        "different checker operation, caller, input or rights",
    )
    require(
        (gate / "stdin").read_bytes() == source
        and (gate / "stdout").read_bytes() == reply
        and not (gate / "stderr").read_bytes()
        and process["sent"] == len(source)
        and process["exit"] == 0
        and process["signal"] is None
        and process["failure"] is None
        and 0 < process["elapsedMicros"] <= session["timeoutMicros"],
        "wrong checker request, response or process",
    )
    return {
        **actual,
        "step": expected["step"],
        "request": number,
        "record": record,
        "status": final["status"],
        "timeMicros": session["operatorUnixMicros"],
    }


def published(run, review, scope, invocation):
    """Recompute every structural/semantic production log against the actual executed actions."""
    data = Archive()
    prefix = run.name + "/"
    link = prefix + "build/link/"
    for folder in ("generated/", "build/link/"):
        for key, pin in files(local(run, folder.rstrip("/"))).items():
            path = folder + key
            data.pins[prefix + path] = pin
            data.sizes[prefix + path] = direct(run, path).stat().st_size
    data.pins[prefix + "instance.json"] = sha(direct(run, "instance.json"))
    for name in (
        "binding-audit.json",
        "build/link/engine.json",
        "build/link/program/events.jsonl",
        "build/link/program/launch.command.json",
        "build/link/program/launch.metrics.json",
        "build/link/program/launch.exit",
    ):
        data.raw[prefix + name] = direct(run, name).read_bytes()
    data.production[link + "program/spawns.json"] = spawned(
        direct(run, "build/link/program/spawns.json").read_bytes()
    )
    profile = SimpleNamespace(
        out="",
        a=data,
        files=review.bundle,
        source=review.source,
        host=SimpleNamespace(
            library=review.before["toolchain/library.lock.json"], cache=review.upstream
        ),
    )
    build_tail(invocation, "prove", scope, profile, "publish-checked-program")


def stages(run, review, scope, state, obs, seen):
    initial = review.scope(run.name)
    before = {
        k: v for k, v in state["inputs"].items() if not k.startswith("generated/")
    }
    before["scope/generated-absent"] = digest(b"source only")
    require(before == review.before, "unrelated source-only scope")
    job = obs["background"]
    submission = None
    if job:
        submission = read(
            direct(run, "background/submission.json"), job["submissionSha256"]
        )
        once(seen, token(submission["invocation"]))
        require(
            submission["inputs"] == job["inputsSha256"] == initial["inputs"]
            and submission["authorization"] == state["checkerReceipts"][0],
            "submission refers to different initial inputs",
        )
    expected = sequence(review, scope, obs, submission)
    stopped = obs.get("stopped") is True
    refs = state["checkerReceipts"]
    require(len(refs) <= len(expected), "extra checker receipts")
    observed = []
    folders = set()
    for rel, item in zip(refs, expected):
        file = direct(run, rel)
        require(
            rel == f"acceptance/{file.parent.name}/receipt.json", "indirect receipt"
        )
        row = transcript(file.parent, review, item, seen, read(file))
        folders.add(file.parent.name)
        observed.append(row)
        if item["stage"] == "prove":
            require(rel == state["proof"]["receipt"], "wrong proof receipt")
            published(run, review, scope, read(direct(file.parent, "invocation.json")))
    actions([{k: r[k] for k in expected[0]} for r in observed], expected, stopped)
    require(
        len(folders) == len(refs)
        and {p.name for p in local(run, "acceptance").iterdir()} == folders
        and (state["proof"] is not None) == (observed[-1]["stage"] == "prove")
        and all(
            a["timeMicros"] <= b["timeMicros"] for a, b in itertools.pairwise(observed)
        ),
        "repeated, incomplete or disordered checker records",
    )
    return observed
