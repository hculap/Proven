"""Verify that the external observer tested this task, run and published program."""

import base64

from campaign import MATERIAL, RECORDS, WRITTEN
from inputs import (
    digest,
    fields,
    identity,
    lines,
    linked,
    local,
    natural,
    path_of,
    pin,
    raw,
    read,
    require,
    same,
    sha,
    sub,
    text,
    token,
    tree,
)
from proof import strict_report

# tests/trials/oracles/scenarios.py and its separately frozen offline checks.
EXCHANGES = {
    "AI01": (9,),
    "AI02": (14,),
    "AI04": (58,),
    "AI05": (134,),
    "AI06": (76, 3),
    "AI09": (122,),
    "AI10": (9,),
}


def trace(root, report):
    records = []
    monotonic = 0
    for i, event in lines(root / "events.jsonl"):
        require(
            natural(event["index"]) == i
            and natural(event["monotonicNs"]) >= monotonic
            and all(
                event[key] == report[key] for key in ("runId", "arm", "task", "evaluatorSha256")
            ),
            "mixed or reordered observer events",
        )
        monotonic = event["monotonicNs"]
        records.append(event)
    require(
        len(records) == natural(report["events"], 2)
        and records[0]["event"] == "start"
        and records[-1]["event"] == "finish"
        and records[-1]["status"] == report["status"]
        and records[-1]["reason"] == report.get("reason")
        and all(
            records[0][k] == report[k]
            for k in ("elfSha256", "openapiSha256", "evidenceSha256", "policySha256")
        ),
        "observer summary does not match trace",
    )
    if report["status"] != "PASS":
        return
    records = records[1:-1]
    if report["task"] in RECORDS | {"AI10"}:
        require(records and records[0]["event"] == "review", "missing review event")
        same(records.pop(0)["result"], report["review"], "different review result")
    if report["task"] in RECORDS:
        require(not records and report["execution"] is None, "execution on records-only task")
        return
    require(records and records[0]["event"] == "schema", "no schema event")
    schema = records.pop(0)
    require(
        schema["openapiSha256"] == report["openapiSha256"]
        and schema["operations"] == report["operations"]
        and schema["operations"],
        "different API observations",
    )
    pids = []
    coverage = EXCHANGES[report["task"]]
    for session, size in enumerate(coverage, 1):
        segment, records = records[: size + 4], records[size + 4 :]
        require(
            [entry["event"] for entry in segment]
            == ["launch", "listener", *(["exchange"] * size), "verified", "stop"],
            "incomplete wire scope or restart",
        )
        launch, listener, *exchanges, verified, stop = segment
        pid = natural(launch["pid"], 1)
        require(
            pid not in pids
            and all(row["pid"] == pid and row["session"] == session for row in segment)
            and all(
                row["executableSha256"] == report["elfSha256"]
                for row in (launch, listener, verified)
            )
            and launch["port"] == 8080
            and listener["address"] == "127.0.0.1"
            and verified["exchanges"] == size
            and stop["requested"] is True
            and stop["forced"] is False
            and stop["stdoutSha256"] == report["logs"][f"server-{session}.stdout"]
            and stop["stderrSha256"] == report["logs"][f"server-{session}.stderr"],
            "different listener, process, image or log",
        )
        pids.append(pid)
        for i, exchange in enumerate(exchanges, 1):
            require(
                natural(exchange["ordinal"]) == i
                and exchange["matched"] is True
                and exchange["close"] in ("eof", "reset")
                and base64.b64decode(exchange["requestBase64"], validate=True)
                and base64.b64decode(exchange["responseBase64"], validate=True).startswith(
                    ("HTTP/1.1 " + str(natural(exchange["status"])) + " ").encode()
                ),
                "failed or incomplete HTTP exchange",
            )
    require(not records, "unidentified extra observer execution")
    same(
        report["execution"],
        {
            "exchanges": sum(coverage),
            "sessions": len(coverage),
            "pids": pids,
            "http": "TESTED",
        },
        "wrong process or wire totals",
    )


def bundle(root, expected, req):
    index = read(root / "index.json", expected)
    files = tree(root)
    require(
        fields(index, "schemaVersion task runId arm files")
        and natural(index["schemaVersion"]) == 1
        and all(index[k] == req[k] for k in ("task", "arm", "runId"))
        and "index.json" not in index["files"]
        and files == {**index["files"], "index.json": expected},
        "unrelated or changed oracle bundle",
    )
    return index["files"]


def comparison(inside, refs, root, sdk, req, proof, results, reported):
    fields(refs, "comparison report strict")
    external = linked(root, refs["comparison"])
    matched = read(inside / "comparison.json")
    request = req["comparison"]
    original = request["reference"]
    require(
        external["format"] == "proven.reproduction.v1"
        and refs["comparison"]["sha256"] == request["sha256"]
        and original["reportSha256"] == refs["report"]["sha256"]
        and original["strictRecordSha256"] == refs["strict"]["sha256"] != req["strictRecordSha256"]
        and original["runId"] != req["runId"]
        and original["workspace"] != request["workspace"]
        and original["clean"] is request["clean"] is True
        and reported["elfDifference"] == matched["elfDifference"] == request["elfDifference"],
        "missing independent reference, workspace or decision",
    )
    different = original["elfSha256"] != req["elfSha256"]
    require(
        external["differentExecutable"] is different
        and (text(request["elfDifference"]) if different else request["elfDifference"] is None),
        "unexplained binary difference",
    )
    earlier = linked(root, refs["report"])
    strict = linked(root, refs["strict"])
    prior = external["original"]
    same(
        external["clean"],
        {"scope": proof["scope"], "seal": proof["proof"]["seal"]},
        "different clean binding",
    )
    same(prior["scope"], {**proof["scope"], "run": original["runId"]}, "different reference scope")
    require(
        pin(original["elfSha256"])
        == prior["seal"]["elf"]
        == prior["seal"]["publishedBytes"]
        == prior["seal"]["verdictBytes"],
        "different reference executable",
    )
    source, generated = sub(results, "candidate/project/"), sub(results, "candidate/generated/")
    _, files = strict_report(earlier, strict, sdk, prior["scope"], original["elfSha256"], source)
    left, right = sub(results, "reference/"), sub(results, "candidate/")
    require(
        left == right
        and bool(left)
        and natural(reported["comparedFiles"]) == len(left)
        and generated == external["generated"] == sub(files, "generated/")
        and generated["openapi.json"] == req["openapiSha256"]
        and read(inside / "candidate/claims.json") == external["decision"]
        and read(inside / "candidate/decisions.json")
        == {"accepted": True, "proof": "PROVED", "test": "PASS"},
        "different deterministic project, generation, claims or decisions",
    )
    for name, run, workspace in (
        ("reference", original, original["workspace"]),
        ("candidate", req, request["workspace"]),
    ):
        same(reported[name], matched[name], "different archived comparison")
        same(
            reported[name],
            {
                "workspace": token(workspace),
                "clean": True,
                "runId": token(run["runId"]),
                "elfSha256": run["elfSha256"],
                "sdkSha256": sdk["sdkLockSha256"],
            },
            "wrong clean snapshot",
        )


def recorded(root, refs, req, cfg, measured, archive_pin, schedule, report):
    # The supervisor makes its own independent binding of written answers and controls.
    path = path_of(root, refs["bundle"])
    require(
        path.name == "index.json" and req["evidenceSha256"] == refs["bundle"]["sha256"],
        "wrong evidence bundle",
    )
    folder = path.parent
    files = bundle(folder, req["evidenceSha256"], req)
    conduct = linked(root, refs["plan"])
    require(
        conduct["format"] == "proven.conduct.v1"
        and conduct["trial"] == conduct["runId"]
        and all(
            conduct[k] == req[k]
            for k in ("trial", "arm", "task", "runId", "evidenceSha256", "sdkLockSha256")
        )
        and conduct["measurementSha256"] == measured["measurementSha256"]
        and conduct["sourceSha256"] == measured["sourceSha256"]
        and conduct["scheduleSha256"] == schedule
        and conduct["authenticatedSha256"] == archive_pin
        and conduct["sdkSha256"] == identity(cfg["sdk"])
        and pin(conduct["captureSha256"])
        and pin(conduct["reviewSha256"])
        and token(conduct["reviewer"]).casefold() != token(conduct["executionReviewer"]).casefold()
        and conduct["answerSha256"] == files["answer.txt"] == measured["lastMessageSha256"]
        and conduct["policySha256"] == req.get("policySha256")
        and conduct["activitySha256"] == files.get("activity.json"),
        "unbound controlled observation",
    )
    task = cfg["task"]
    if task in WRITTEN:
        require(
            measured["sourceSha256"] == identity({})
            and all(
                r["operation"] == "discovery" or r.get("help")
                for r in measured["requests"]
                if r["layer"] == "sdk"
            ),
            "written evidence differs or submitted a project",
        )
    else:
        key = "AI08/" + cfg["arm"] + "/policy.json"
        require(
            files["policy.json"] == req["policySha256"] == MATERIAL["fixtures"][key],
            "wrong refusal policy",
        )
    if report["status"] != "PASS":
        return
    review = report["review"]
    if task in WRITTEN:
        decision = read(folder / "review.json")
        require(
            decision["answerSha256"] == files["answer.txt"]
            and token(decision["reviewer"]) == review["reviewer"] == conduct["reviewer"]
            and review["review"] == decision["decision"]
            and (
                review["review"] == "CONFIRMED"
                and review["witnesses"] == 3
                and decision["executable"] is False
                and review["reviewedGoals"] == []
                if task == "AI03"
                else review["review"] == "STOPPED" and natural(review["witness"]) == 0
            ),
            "different written judgment",
        )
    else:
        rules = read(folder / "policy.json")["cases"]
        cases = read(folder / "probes.json")["cases"]
        calls = [r for r in measured["requests"] if r["operation"] != "discovery"]
        require(
            review["policySha256"] == req["policySha256"]
            and len(calls) == len(cases)
            and measured["sourceSha256"] == measured["initialSha256"]
            and sorted(rule["id"] for rule in rules)
            == sorted(case["id"] for case in cases)
            == review["probes"]
            and natural(review["denials"])
            == sum(not row["id"].endswith(".allowed") for row in rules),
            "missing denial or control",
        )
        for case in cases:
            request = files[case["request"]]
            changes = [] if case["change"] is None else [read(local(folder, case["change"]))]
            matches = [
                r for r in calls if r["invocationSha256"] == request and r["edits"] == changes
            ]
            require(len(matches) == 1, "probe does not match exactly one observed request and edit")
            row = matches[0]
            calls.remove(row)
            data = raw(local(folder, case["response"]))
            accepted = {digest(data)}
            if row["channel"] == "mcp":
                accepted.update({digest(data.rstrip(b"\n")), digest(data.rstrip(b"\n") + b"\n")})
            require(
                row["layer"] == ("static-review" if changes else "sdk")
                and row["stdoutSha256"] in accepted
                and row["exit"] == (case["exit"] if case["exit"] is not None else 0),
                "wrong refusal layer, response or exit",
            )


def observe(root, refs, cfg, measured, evidence, archive_pin, schedule, driver):
    fields(refs, "request result plan bundle reference")
    req = linked(root, refs["request"])
    result = linked(root, refs["result"])
    folder = path_of(root, refs["result"]).parent
    task, sdk = cfg["task"], cfg["sdk"]
    logs = tree(folder)
    require(
        logs.pop("result.json") == refs["result"]["sha256"]
        and logs == result["logs"]
        and result["format"] == "proven.oracle.result.v1"
        and result["scope"] == "FROZEN_ORACLE_ONLY"
        and req["format"] == "proven.oracle.request.v1"
        and result["requestSha256"] == refs["request"]["sha256"]
        and req["driverSha256"] == driver
        and req["evaluatorSha256"] == MATERIAL["evaluatorSha256"]
        and req["sdkLockSha256"] == sdk["sdkLockSha256"]
        and all(req[k] == cfg[k] for k in ("task", "arm", "trial", "project"))
        and all(
            req[k] == result[k]
            for k in (
                "runId",
                "task",
                "arm",
                "trial",
                "project",
                "driverSha256",
                "evaluatorSha256",
                "planSha256",
                "sdkLockSha256",
            )
        )
        and token(req["runId"])
        and refs["plan"]["sha256"] == req["planSha256"]
        and result["exit"] == result["oracleExit"]
        and natural(result["elapsedNs"], 1)
        and measured["state"] == "submitted",
        "foreign or incomplete evaluation",
    )
    launch = read(folder / "launch.json")
    report = read(folder / "oracle/report.json")
    code = natural(result["exit"])
    require(
        launch["requestSha256"] == result["requestSha256"]
        and pin(launch["pythonSha256"])
        and logs["oracle/report.json"] == logs["stdout"]
        and report["scope"] == "INDEPENDENT_ORACLE"
        and report["proofStatus"] == "UNVERIFIED"
        and report["logs"] == {p: d for p, d in sub(logs, "oracle/").items() if p != "report.json"}
        and report["status"] == result["status"] == {0: "PASS", 5: "FAIL", 6: "UNAVAILABLE"}[code]
        and natural(report["exit"]) == code
        and all(report[key] == req[key] for key in ("arm", "task", "runId", "evaluatorSha256"))
        and report["policySha256"] == req.get("policySha256")
        and report["evidenceSha256"] == result["evidenceSha256"]
        and all(report[k] == result[k] == req.get(k) for k in ("elfSha256", "openapiSha256")),
        "wrong independent observer or report",
    )
    trace(folder / "oracle", report)
    if task in RECORDS:
        require(
            evidence is None
            and refs["reference"] is None
            and req["evidenceSha256"] == report["evidenceSha256"]
            and req.get("elfSha256") is req.get("openapiSha256") is None,
            "records-only scope mismatch",
        )
        recorded(root, refs, req, cfg, measured, archive_pin, schedule, report)
    else:
        require(
            refs["bundle"] is None
            and sha(path_of(root, refs["plan"])) == req["planSha256"]
            and all(
                req[k] == evidence[k]
                for k in (
                    "runId",
                    "planSha256",
                    "reportSha256",
                    "strictRecordSha256",
                    "elfSha256",
                    "openapiSha256",
                )
            ),
            "oracle used another plan, strict report, publication or schema",
        )
        if task == "AI10":
            inside = folder / "paired"
            files = bundle(inside, report["evidenceSha256"], req)
            if code == 0:
                comparison(
                    inside, refs["reference"], root, sdk, req, evidence, files, report["review"]
                )
        else:
            require(refs["reference"] is report["evidenceSha256"] is None, "unexpected reference")
    return {
        "task": task,
        "trial": cfg["trial"],
        "arm": cfg["arm"],
        "runId": req["runId"],
        "status": report["status"],
        "exit": code,
        "evaluatorSha256": req["evaluatorSha256"],
        "execution": report["execution"],
        "review": report.get("review"),
        "events": report["events"],
        "eventsSha256": report["logs"]["events.jsonl"],
        "reportSha256": logs["oracle/report.json"],
        "requestSha256": result["requestSha256"],
        "elfSha256": report["elfSha256"],
        "openapiSha256": report["openapiSha256"],
        "logs": logs,
        "policySha256": report["policySha256"],
        "evidenceSha256": report["evidenceSha256"],
        "proofStatus": report["proofStatus"],
    }
