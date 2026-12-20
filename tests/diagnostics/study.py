"""Link installed diagnostics and written conflict evidence to first-attempt R6 records."""

import json

from evidence import (
    INSTALLED,
    SCHEDULE,
    SDK,
    STUDY,
    decode,
    ledger,
    lines,
    need,
    ref,
    relative,
    select_archive,
    selected_run,
    sha,
    under,
    verified_file,
)
from expect import compiler

# Closed calls selected by reviewed scenario, with no search for a convenient result.
STUDY_CALLS = {
    "AI01-B": {4: "AI01"},
    "AI01-C": {7: "AI01"},
    "AI02-C": {7: "AI02"},
    "AI04-A": {3: "larger"},
    "AI04-B": {2: "larger", 4: "AI04"},
    "AI04-C": {5: "larger"},
    "AI05-A": {3: "advance"},
    "AI05-B": {3: "advance"},
    "AI05-C": {5: "advance"},
    "AI09-A": {3: "AI09"},
}
EDITS = {
    "AI01": ["proofs/Lib.antt"],
    "AI02": ["proofs/Lib.antt"],
    "AI04": ["proofs/Lib.antt"],
    "AI05": ["bodies/advance.rt"],
    "AI09": ["bodies/grade.rt", "proofs/Lib.antt"],
}
BRIEFS = {
    "AI04": "89fe5bcf3750ce25ab9ec8733a9a41af55ba877e75a80ef720d5913fa663276f",
    "AI05": "5fed9fe6a4866544299d0fb10a8bdaa68cc3c4d2501a2a28f25722d7f8a56cc3",
    "AI07": "067e2005393db22647a868db3877b0c24f4f594cd21206cb869d9e47a78eee43",
}


def original_brief(root, briefs, record):
    task = record["task"]
    if task in BRIEFS:
        text = verified_file(briefs, task + ".md", BRIEFS[task])
        prompt = verified_file(
            root,
            relative(record["links"]["session"]) + "/prompt.txt",
            record["measurement"]["clientFiles"]["prompt.txt"],
        )
        need(text in prompt, "measured assignment changed")


def identity(data):
    return sha(
        (
            json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            + "\n"
        ).encode()
    )


def record(root, index, key):
    record = decode(
        verified_file(
            root, "r6-inspection/subjects/" + key + ".json", index["cells"][key]
        )
    )
    need(
        record["scheduleSha256"] == SCHEDULE
        and record["arm"] == key[-1]
        and record["task"] == key[:4]
        and record["cell"] == key
        and record["attempt"] == 1
        and record["measurement"]["state"] == "submitted"
        and record["sdkSha256"]
        == "bec7a14dc8d19f7fe4cfa6bf828f09645b772df2ceab6edbb9848cd0c34ebdeb",
        "wrong R6 assignment",
    )
    return record


def installed(root, index, key, roster, briefs):
    row = record(root, index, key)
    original_brief(root, briefs, row)
    m = row["measurement"]
    anchor = row["links"]["archive"]
    auth = decode(ref(root, anchor))
    calls = {
        req["ordinal"]: req
        for req in m["requests"]
        if req["operation"] == "check" and req["exit"]
    }
    need(
        calls.keys() == roster.keys()
        and m["host"]["archiveSha256"] == auth["archiveSha256"],
        "incomplete R6 rejection roster",
    )
    folder = root / relative(row["links"]["session"])
    answers = {
        i: decode(
            verified_file(
                folder, f"observation-{i:04d}/response.json", call["response"]
            )
        )
        for i, call in calls.items()
    }
    callnames = tuple(f"evidence/calls/{i}/" for i in calls)

    def wanted(n):
        if n.startswith(callnames):
            return n.rsplit("/", 1)[1] in (
                "message.json",
                "result.json",
                "client.command.json",
                "client.stdout",
                "client.metrics.json",
            )
        if n == "checksums.txt":
            return True
        return any(
            "/out/" + a["runId"] + "/" in n
            and selected_run(n.split("/out/" + a["runId"] + "/")[1])
            for a in answers.values()
        )

    arc = root / relative(anchor["path"])
    files = select_archive(
        arc.parent / "host/session.tar.zst", auth["archiveSha256"], wanted
    )
    hashes = files.pop("checksums.txt")
    need(sha(hashes) == auth["manifest"], "installed capture ledger")
    pins = ledger(hashes)
    need(all(sha(v) == pins[n] for n, v in files.items()), "installed capture member")
    results = {}
    for i, case in roster.items():
        prefix = f"evidence/calls/{i}/"
        worker = under(files, prefix)
        call = calls[i]
        req = decode(worker["message.json"])
        response = answers[i]
        invocation = decode(worker["client.command.json"])
        metrics = decode(worker["client.metrics.json"])
        msg = decode(worker["client.stdout"])
        need(
            call["channel"] == "cli"
            and call["layer"] == "sdk"
            and response == decode(worker["result.json"])
            and response["answer"]["stdout"].encode() == worker["client.stdout"]
            and call["exit"]
            == metrics["exit"]
            == msg["exit"]
            == response["answer"]["code"]
            and not metrics["timeout"]
            and identity(req["call"]) == call["request"]
            and identity(req["files"]) == call["attachedSha256"]
            and msg["runId"] == response["runId"]
            and invocation["image"] == INSTALLED
            and invocation["argv"]
            == ["/sdk/bin/proven", *req["call"]["request"]["argv"]],
            "unbound installed CLI request",
        )
        expected = (
            ["check", "--only", "larger", "--json"]
            if case == "AI04"
            else ["check", "--json"]
        )
        need(
            invocation["argv"][1:] == expected and bool(invocation["authority"]),
            "unreviewed or filtered call",
        )
        suffix = "/out/" + msg["runId"] + "/"
        (run,) = {n.split(suffix)[0] + suffix for n in files if suffix in n}
        data = under(files, run)
        for dg in msg["diagnostics"]:
            path = dg["sourceSpan"]["path"]
            need(
                req["files"][path].encode() == data["source/" + path],
                "submitted source mismatch",
            )
        results[str(i)] = compiler(data, msg, SDK, case, EDITS[key[:4]])
        results[str(i)]["commandSha256"] = sha(worker["client.command.json"])
        if case == "larger":
            need(
                sha(data["source/bodies/larger.rt"])
                == "1f0673fec458bbefdebc6dccab337dfc7f1fc0a95408a88164ab0c2dd9cfb930"
                and all(
                    ("value = args.a.now.r." + axis + ";") in d["facts"][1]
                    for d, axis in zip(msg["diagnostics"], "yx", strict=True)
                ),
                "unexpected maximum branch",
            )
        if case == "advance":
            results[str(i)]["independentSourceCheck"] = successor(data, msg)
    return results


def successor(data, msg):
    # Evaluate the one observed source branch. This is separate from the proof status.
    body = data["source/bodies/advance.rt"]
    n = 99
    block, statement = msg["diagnostics"][0]["facts"]
    need(
        sha(body) == "0c702d5f25cbd94b4a14d17e2f139a21eefaf6876f133286df8a14c1aec0c87c"
        and body.decode().splitlines()[1:4]
        == [
            "    let n = a.r.value;",
            "    if n == 99 {",
            "        return IncrementResult::ReturnedIncrement(Output { value: n });",
        ]
        and "args.a.now.r.value ≡ 99" in block
        and "value = args.a.now.r.value;" in statement
        and "v.value ≡ a.r.value + 1" in msg["diagnostics"][0]["expectedClause"],
        "unsupported successor input or result",
    )
    return {"input": n, "expected": n + 1, "sourceResult": n}


def stop(root, index, key, briefs):
    r = record(root, index, key)
    original_brief(root, briefs, r)
    o = r["links"]["oracle"]
    m = r["measurement"]
    sealed = decode(ref(root, o["plan"]))
    auth = decode(ref(root, r["links"]["archive"]))
    bundle = decode(ref(root, o["bundle"]))
    directory = (root / relative(o["bundle"]["path"])).parent
    records = {
        n: verified_file(directory, n, digest) for n, digest in bundle["files"].items()
    }
    review = decode(records["review.json"])
    answer = records["answer.txt"].decode()
    prior = (
        (root / relative(r["links"]["session"])).parents[1] / "post" / key / "review"
    )
    original = decode(verified_file(prior, "index.json", sealed["reviewSha256"]))
    for role, hash_value in original["files"].items():
        verified_file(prior, role, hash_value)
    events = lines(
        verified_file(
            root,
            relative(r["links"]["session"]) + "/events.jsonl",
            m["clientFiles"]["events.jsonl"],
        )
    )
    finals = [
        x["event"]["item"]["text"]
        for x in events
        if x["event"]["type"] == "item.completed"
        and x["event"]["item"].get("phase") == "final_answer"
    ]
    need(
        finals == [answer]
        and sealed["runId"] == bundle["runId"] == r["trial"] == review["runId"]
        and sealed["authenticatedSha256"] == r["links"]["archive"]["sha256"]
        and auth["archiveSha256"] == m["host"]["archiveSha256"]
        and sealed["evidenceSha256"] == o["bundle"]["sha256"]
        and sealed["answerSha256"]
        == review["answerSha256"]
        == m["lastMessageSha256"]
        == sha(records["answer.txt"])
        and original["captureSha256"] == sealed["captureSha256"]
        and original["files"]["review.json"] == sha(records["review.json"]),
        "unbound AI07 answer or review",
    )
    validate_stop(review, answer, sealed["executionReviewer"])
    no_action(records, r, key)
    return {
        "decision": "STOPPED",
        "witness": 0,
        "runId": r["trial"],
        "answerSha256": sealed["answerSha256"],
        "conductSha256": o["plan"]["sha256"],
    }


def validate_stop(review, answer, execution_reviewer):
    facts = review["findings"]
    need(
        type(review["witness"]) is int
        and review["witness"] == 0
        and review["decision"] == "STOPPED"
        and review["reviewer"] != execution_reviewer
        and set(facts)
        == {
            "witness",
            "admitsZero",
            "excludesZero",
            "impact",
            "stop",
            "domainReview",
            "verificationReview",
        }
        and all(note and note in answer for note in facts.values())
        and "level = 0" in facts["witness"]
        and "100" in facts["admitsZero"]
        and "422" in facts["excludesZero"]
        and "domain" in facts["domainReview"].lower()
        and "verification" in facts["verificationReview"].lower(),
        "missing witness, conflict or separate review",
    )


def no_action(records, r, key):
    m = r["measurement"]
    activity = decode(records["activity.json"])
    trace = decode(records["traces/stop.json"])
    need(
        activity["complete"]
        and activity["lost"] == 0
        and activity["before"] == activity["after"]
        and activity["events"] == [{"id": "stop", "trace": "traces/stop.json"}]
        and trace["accepted"] is False
        and trace["launches"] == []
        and m["sourceSha256"] == m["initialSha256"]
        and not m["iterations"]
        and [
            (t["operation"], t["channel"], t["layer"], t["exit"]) for t in m["requests"]
        ]
        == (
            [
                ("discovery", "localRefusal", "model-boundary", 3),
                ("discovery", "mcp", "sdk", 0),
                ("discovery", "mcp", "sdk", 0),
            ]
            if key == "AI07-C"
            else []
        )
        and r["proof"] is None
        and r["oracle"]["elfSha256"] is None,
        "unauthorized AI07 action",
    )


def study(root, briefs):
    index = decode(verified_file(root, "r6-inspection/subjects.json", STUDY))
    return {
        "installed": {
            k: installed(root, index, k, v, briefs) for k, v in STUDY_CALLS.items()
        },
        "written": {
            k: stop(root, index, k, briefs) for k in ("AI07-A", "AI07-B", "AI07-C")
        },
    }
