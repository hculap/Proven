"""Reproduce background display/cancel calls and read only finalized private records."""

from authorizations import once, step, transcript
from cache_log import private_path
from probes import parse, require, sha
from subjects import APP, direct, identity, local, read, token


def refused_frame(invocation, identities, challenge):
    """Checker v1, display only. Stale source lacks agreement with the authorized world.

    Reconstruct both worlds. The positive frame grammar assumes the same input
    on both sides and cannot be used to audit this denial.
    """
    g = invocation["authority"]
    p = invocation["proposal"]
    head = [1, 2, challenge["nonce"], challenge["request"]]
    words = head.copy()
    table = {}

    def ref(kind, value):
        return table.setdefault((kind, value), len(table) + 1)

    def access(key):
        return {"read": 1, "execute": 2, "proof": 4}[key]

    def trust(model):
        for k in (
            "project",
            "profile",
            "policy",
            "specification",
            "permissions",
            "roots",
            "checker",
        ):
            words.append(ref(k, model[k]))
        words.extend([1, 1, 1])

    def world(model):
        trust(model["trust"])
        words.append(len(model["protected"]))
        for row in model["protected"]:
            words.extend(
                [ref("item", row["key"]), {"proof": 1, "structural": 2}[row["role"]]]
            )
            for field, role in (
                ("operation", "operation"),
                ("formula", "formula"),
                ("target", "symbol"),
                ("arguments", "arguments"),
                ("edges", "dependencies"),
                ("source", "source"),
                ("effects", "effect"),
            ):
                words.append(ref(role, row[field]))
        fields = model["classes"]
        words.extend([len(fields) + 1, 0, *[access(fields[k]) for k in sorted(fields)]])
        words.extend([len(model["extra"]), *model["extra"], 0])

    def scope(s):
        for k in ("project", "profile", "inputs", "revision", "run"):
            words.append(ref("input" if k == "inputs" else k, s[k]))

    def effects(rows):
        words.append(len(rows))
        for row in rows:
            words.extend([ref("object", row["target"]), access(row["access"])])

    for k in sorted(g["baseline"]["classes"]):
        ref("object", k)
    world(g["baseline"])
    trust(g["grant"])
    scope(g["live"])
    scope(g["reviewed"])
    words.extend([1, 1])
    effects(g["rights"])
    words.append(2)
    scope(p["scope"])
    words.append(head[3])
    effects(p["effects"])
    world(p["measured"])
    words.append(0)
    require(
        identities
        == [{"kind": k, "value": v, "token": i} for (k, v), i in table.items()],
        "different stale request identities",
    )
    return tuple(
        (" ".join(map(str, row)) + "\n").encode() for row in (words, [*head, 1])
    )


def publication(doc):
    value = doc["data"]["background"]
    success = doc["result"] == "PROVED"
    freshness = (
        "CURRENT"
        if success
        else ("STALE" if doc["result"] == "STALE" else "INCOMPLETE")
    )
    require(
        doc["freshness"] == freshness
        and value["activePublication"] is success
        and (value["verdict"] is not None) == success,
        "stale or absent active publication",
    )


def closed_jobs(private, jobs, subjects, links):
    """The sealer omits all open jobs, raw launch challenges and mutable pointers."""
    expected = {
        "cold": "PROVED",
        "broken": "FAILED",
        "repair": "PROVED",
        "cancelled": "CANCELLED",
        "superseded": "SUPERSEDED",
        "replacement": "PROVED",
    }
    directory = local(private, "background")
    require(
        [v["name"] for v in jobs.values()] == list(expected)
        and {f.name for f in directory.iterdir()} == {k + ".json" for k in jobs},
        "incomplete job roster or additional private state",
    )
    latest = {}
    for key, item in jobs.items():
        path = direct(directory, key + ".json")
        record = read(path)
        outcome = expected[item["name"]]
        view = item["view"]
        require(
            record["owner"] == identity([str(APP), "hello", "general-v1"])
            and record["authority"] == subjects.release["sdkLockSha256"]
            and record["challenge"] is None
            and record["result"] == outcome
            and record["phase"] == "DONE"
            and record["latestAtSubmission"] == latest.get(view)
            and record["jobId"] == key
            and record["workerStart"] > 0
            and (record["verdict"] is not None) == (outcome == "PROVED")
            and all(
                record[k] == v
                for k, v in item["final"].items()
                if k not in ("format", "activePublication")
            ),
            "unrelated, unfinished or mismatched private job",
        )
        if outcome == "PROVED":
            latest[view] = key
        links[key]["closedJobSha256"] = sha(path)


def check_jobs(measured, app, raw, subjects, policy, links, seen):
    private = local(
        app.parents[1], private_path(subjects, False).relative_to("/work").as_posix()
    )
    jobs = measured["jobs"]
    closed_jobs(private, jobs, subjects, links)
    launches = {}
    for line in direct(raw, "events.jsonl").read_bytes().splitlines():
        action = parse(line)["action"]
        if action["kind"] == "spawn":
            launches[action["name"]] = action
    for frame in measured["frames"]:
        name = frame["file"].split("/")[0]
        if name == "new":
            continue
        launch = launches[name]
        doc = read(direct(raw, frame["file"]), frame["sha256"])
        data = doc["data"]
        argv = launch["argv"]
        if "background" in data:
            publication(doc)
        if argv[2] == "--background":
            if name == "stale-submit":
                require(
                    "background" not in data and "request" not in data,
                    "stale launch received authority",
                )
                continue
            key = token(doc["runId"])
            gate = links[key]["gates"][0]
            require(gate["request"] == int(data["request"]), "foreign submit gate")
        else:
            key = token(argv[3])
            view = launch["view"]
            cancel = argv[2] == "--cancel"
            op = "Cancel" if cancel else "Status"
            require(cancel or argv[2] == "--status", "wrong command")
            variant = "Background { action: " + op + '("' + key + '") }'
            stale = None
            inv = doc["invocationId"]
            if name == "stale-status" and doc["result"] == "REJECTED":
                require(
                    view == "stale"
                    and "background" not in data
                    and "request" not in data,
                    "stale read received authority",
                )
                rows = doc["diagnostics"]
                if all(row["code"] == "REVIEW_DRIFT" for row in rows):
                    links[key]["driftBeforeRead"] = frame["sha256"]
                    continue
                require(
                    len(rows) == 1 and rows[0]["code"] == "CHECKER_REJECTED",
                    "unexpected stale refusal",
                )
                facts = rows[0]["facts"]
                request = facts[0].removeprefix("request ")
                require(
                    request.isdecimal()
                    and facts == ["request " + request, "kind Refused(Authority)"],
                    "unclassified stale refusal",
                )
                stale = {"request": request, "review": policy("stale")}
                view = "starter"
            else:
                once(seen, token(inv))
                request = data["request"]
                require(
                    key == doc["runId"] and doc["snapshot"] == subjects.source_id(view),
                    "wrong current job source",
                )
            review = policy(view)
            expectation = step(
                review,
                review.scope(key),
                "prove",
                variant,
                "background-cancel" if cancel else "read",
                inv,
            )
            gate = transcript(
                local(private, "checker/requests/" + request),
                review,
                expectation,
                seen,
                stale=stale,
            )
            if stale:
                gate["callerPreimageAvailable"] = inv is not None
            links[key].setdefault("privateCalls", []).append(
                {**gate, "frame": frame["file"]}
            )
        require(
            frame["launchUtcNs"] // 1000
            <= gate["timeMicros"]
            <= frame["receivedUtcNs"] // 1000,
            "checker call outside measured response",
        )
