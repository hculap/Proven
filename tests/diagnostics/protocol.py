"""Observed RPC replies, separate CLI projections and interruption behavior."""

import re

from controls import EDITS
from evidence import SOURCE_EXE, M, decode, lines, need, sha, under
from expect import DEADLINE, compiler, error, rejection

REVISION = "1a53a8080ed430ce8c06d67e3b5db7a8bc93a906"
PROTOCOL = {"modern": "2026-07-28", "legacy": "2025-11-25"}
BUSY = error(
    "BUSY",
    "interface",
    6,
    "A project operation is already in progress.",
    "Wait for the current operation or rate window to finish.",
)


def session(data, prefix):
    mode, kind = prefix.split("/")
    operator = data[mode + "/operator.json"]
    auth = decode(operator)
    transcript = data[prefix + "/messages.jsonl"]
    record = decode(data[prefix + "/session.json"])
    metrics = decode(data[prefix + ".metrics.json"])
    need(
        record["session"] == "gh-" + M + "-1-" + mode
        and record["protocol"] == PROTOCOL[kind]
        and record["status"] == "PASS"
        and record["transcriptSha256"] == sha(transcript)
        and record["authoritySha256"] == sha(operator)
        and record["planSha256"] == sha(data[mode + "/plan.json"])
        and record["binarySha256"] == auth["cliSha256"] == SOURCE_EXE
        and auth["revision"] == REVISION
        and auth["active"] is True
        and auth["mcp"] == (["check"] if mode == "interrupt" else [])
        and metrics["exitCode"] == 0
        and not metrics["timeout"]
        and metrics["logSha256"] == sha(data[prefix + ".log"]),
        "wrong session, operator, tool, launch or transcript",
    )
    (proc,) = [row for row in record["steps"] if row["name"] == "mcp"]
    path, cmd = proc["argv"]
    log = data[prefix + ".exec.log"]
    pattern = rf"^{proc['pid']}\s+[\d.]+ execve\(\"{re.escape(path)}\", \[\"{re.escape(path)}\", \"mcp\"\], .*\) = 0$"
    need(
        cmd == "mcp"
        and path.endswith("/rust-build/debug/proven")
        and proc["status"] == 0
        and re.search(pattern, log.decode(), re.MULTILINE),
        "missing recorded MCP process",
    )
    tx = lines(transcript)
    times = [x["atNs"] for x in tx]
    need(
        [x["index"] for x in tx] == list(range(len(tx)))
        and times == sorted(times)
        and record["startNs"] <= times[0] < times[-1] <= record["finishNs"],
        "invalid frame order",
    )
    return tx, {
        "session": record["session"],
        "protocol": record["protocol"],
        "transcriptSha256": sha(transcript),
        "execSha256": sha(log),
    }


def frame(tx, case, side):
    (row,) = [r for r in tx if r["case"] == case and r["side"] == side]
    msg = row["json"]
    need(msg["jsonrpc"] == "2.0", "bad RPC version")
    return msg


def pair(tx, case):
    req = frame(tx, case, "client")
    ans = frame(tx, case, "server")
    need(
        req["id"] == ans["id"]
        and "error" not in ans
        and [
            r["side"]
            for r in tx
            if r["side"] in ("client", "server")
            and r.get("json", {}).get("id") == req["id"]
        ]
        == ["client", "server"],
        "unpaired or duplicate reply",
    )
    return req, ans["result"]


def tool(tx, case, name, args, status=0):
    req, result = pair(tx, case)
    need(
        req["method"] == "tools/call"
        and req["params"]["name"] == "proven_" + name
        and req["params"]["arguments"] == args,
        "wrong tool or arguments",
    )
    message = result["structuredContent"]
    (text,) = result["content"]
    need(
        text["type"] == "text"
        and decode(text["text"]) == message
        and result["isError"] is bool(status)
        and message["exit"] == status
        and message["schemaVersion"] == 1,
        "contradictory MCP result",
    )
    if not status:
        need(
            message["result"] == "READ"
            and message["freshness"] == ("UNKNOWN" if name == "describe" else "CURRENT")
            and message["runId"] == args.get("runId")
            and message["command"] == ("read-report" if name == "report" else name),
            "wrong MCP read status",
        )
    return message


def projection(tx, msg, report):
    args = {
        "projectId": "inventory",
        "snapshot": msg["snapshot"],
        "runId": msg["runId"],
    }
    goals = tool(tx, "goals", "goals", args)
    explain = tool(tx, "explain", "explain", dict(args, index=0))
    read = tool(tx, "report", "report", args)
    need(
        all(
            m["runId"] == msg["runId"]
            and m["snapshot"] == msg["snapshot"]
            and m["projectId"] == "inventory"
            for m in (goals, explain, read)
        )
        and goals["diagnostics"]
        == goals["data"]["goals"]
        == explain["diagnostics"]
        == [explain["data"]["diagnostic"]]
        == msg["diagnostics"]
        and goals["decision"] is explain["decision"] is None
        and read["decision"] == "REJECTED"
        and read["data"]["report"] == report,
        "lost or misrepresented proof failure in MCP reads",
    )
    for row in tx:
        if row["side"] == "cli" and row["case"] in ("goals", "explain"):
            need(
                row["json"]["diagnostics"] == msg["diagnostics"],
                "CLI read differs from proof",
            )
    return {
        "runId": msg["runId"],
        "requests": [
            frame(tx, k, "client")["id"] for k in ("goals", "explain", "report")
        ],
    }


def refusal(tx, case, name, args, expected, command=None):
    msg = tool(tx, case, name, args, expected["exit"])
    rejection(msg, command or name, expected["exit"])
    need(msg["diagnostics"] == [expected], "unexpected RPC diagnostic")
    return frame(tx, case, "client")["id"]


def invalid(tx):
    snap = tool(tx, "describe", "describe", {})["snapshot"]
    args = {"projectId": "inventory", "snapshot": snap}
    prefix = error(
        "INVALID_ARGUMENT",
        "usage",
        2,
        "Missing or invalid only for proven_check.",
        "Read the tool input schema and supply a value of the declared type.",
    )
    stale = error(
        "STALE_SNAPSHOT",
        "policy",
        3,
        "The request identifies a different snapshot.",
        "Read the current project with proven_describe and review the change before proceeding.",
    )
    other = "a" + snap[1:]
    need(other != snap, "stale request is current")
    return {
        "invalidPrefix": refusal(
            tx,
            "invalid-prefix",
            "check",
            dict(args, only="../other"),
            prefix,
            "proven_check",
        ),
        "stale": refusal(tx, "stale", "contracts", dict(args, snapshot=other), stale),
    }


def interruption(tx):
    args = {
        "projectId": "inventory",
        "snapshot": tool(tx, "describe", "describe", {})["snapshot"],
    }
    deadline = error(
        "TIMEOUT", "interface", 6, "The request exceeded its deadline.", DEADLINE
    )
    req = refusal(tx, "deadline", "check", dict(args, timeoutMs=1), deadline)
    command = frame(tx, "cancel-target", "client")
    notice = frame(tx, "cancel", "client")
    need(
        command["params"]["arguments"] == args
        and command["params"]["name"] == "proven_check"
        and command["method"] == "tools/call"
        and command["id"] == 7
        and notice
        == {
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 7},
        }
        and not any(
            r["side"] == "server"
            and (r["case"] == "cancel-target" or r["json"].get("id") == 7)
            for r in tx
        ),
        "cancellation mismatch or late response",
    )
    need(
        [r["case"] for r in tx if r["side"] == "client"]
        == [
            "discovery",
            "list",
            "describe",
            "deadline",
            "deadline-idle-0",
            "deadline-idle-1",
            "cancel-target",
            "busy",
            "cancel",
            "responsive",
            "cancel-idle-0",
            "cancel-idle-1",
        ],
        "interruption sequence",
    )
    for case in ("deadline-idle-0", "busy", "cancel-idle-0"):
        refusal(tx, case, "describe", {}, BUSY)
    for case in ("deadline-idle-1", "cancel-idle-1"):
        need(
            tool(tx, case, "describe", {})["snapshot"] == args["snapshot"],
            "missing recovery",
        )
    ping, pong = pair(tx, "responsive")
    need(
        ping["method"] == "server/discover"
        and PROTOCOL["modern"] in pong["supportedVersions"],
        "session failed to respond after cancellation",
    )
    return {
        "deadline": req,
        "runId": None,
        "invocationId": None,
        "logRef": None,
        "cancelled": command["id"],
    }


def verify(data):
    proof = decode(data["read/prove.json"])
    report = decode(data["read/report.json"])
    run = under(data, "read/work/project/out/" + proof["runId"] + "/")
    result = compiler(run, proof, REVISION, "reserve", EDITS)
    for command, args in (("prove", []), ("report", ["--run-id", proof["runId"]])):
        path = "read/" + command
        obs = decode(data[path + ".metrics.json"])
        need(
            obs["stdoutSha256"] == sha(data[path + ".json"])
            and obs["logSha256"] == sha(data[path + ".log"])
            and obs["exitCode"] == 4
            and not obs["timeout"]
            and decode(data[path + ".command.json"])["argv"][1:]
            == [command, "--strict", *args, "--json"],
            "bad read-session CLI observation",
        )
    rejection(report, "report", 4, run=True)
    full = decode(run["report.json"])
    (v03,) = [p for p in full["properties"] if p["propertyId"] == "V03"]
    need(
        report["decision"] == "REJECTED"
        and full["run"]["status"] == "REJECTED"
        and full["diagnostics"] == proof["diagnostics"]
        and report["diagnostics"] == proof["diagnostics"]
        and v03["proofStatus"] == "OPEN"
        and v03["testStatus"] == "NOT_RUN"
        and report["runId"] == proof["runId"] == full["run"]["runId"]
        and full["run"]["commit"] == REVISION,
        "incorrect report after open proof",
    )
    out = {"compiler": result}
    for key in ("read/modern", "read/legacy", "deny/modern", "interrupt/modern"):
        tx, entry = session(data, key)
        if key.startswith("read/"):
            findings = projection(tx, proof, full)
        elif key == "deny/modern":
            findings = invalid(tx)
        else:
            findings = interruption(tx)
        out[key] = dict(entry, observed=findings)
    return out
