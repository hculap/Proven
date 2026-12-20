"""Reconcile local first-attempt measurements with an authenticated hosted archive."""

import difflib
from collections import Counter
from datetime import datetime

import preparation
from campaign import BUDGET, WRITTEN, visible
from inputs import (
    decode,
    digest,
    direct,
    fields,
    fingerprint,
    identity,
    lines,
    natural,
    pin,
    read,
    require,
    same,
    sha,
)

CAPTURE = ("config.json", "start.json", "end.json", "submission.json", "receipt.json")
CLIENT = CAPTURE + (
    "prompt.txt",
    "controller.json",
    "process.json",
    "probe.json",
    "initial.json",
    "changes.patch",
    "events.jsonl",
)
ATTEMPTS = {"check", "prove", "build", "dev"}
WORDS = ATTEMPTS | {
    "test",
    "mutate",
    "openapi",
    "new",
    "report",
    "describe",
    "read-report",
    "contracts",
    "explain",
    "goals",
}
METHODS = {
    "proven_" + op: op
    for op in ("describe", "contracts", "goals", "explain", "check", "prove", "test", "mutate")
}
METHODS["proven_report"] = "read-report"
TYPES = {"agent_message", "command_execution", "file_change", "mcp_tool_call", "todo_list"}
ALLOWED = {"sdk", "static-review", "operator", "model-boundary"}


def delta(initial, final):
    return "".join(
        line
        for key in sorted(initial.keys() | final.keys())
        if initial.get(key) != final.get(key)
        for line in difflib.unified_diff(
            initial.get(key, "").splitlines(True),
            final.get(key, "").splitlines(True),
            fromfile=("a/" + key) if key in initial else "/dev/null",
            tofile=("b/" + key) if key in final else "/dev/null",
        )
    ).encode()


def costs(usage, complete):
    # A missing field on any turn makes the session total unavailable for that field.
    result = {"microUSD": None}
    missing = {"microUSD": "Per-session cash charge unavailable on a subscription."}
    for values in usage:
        require(type(values) is dict, "malformed usage")
        for key, value in values.items():
            require(key.endswith("_tokens"), "invalid token field")
            natural(value)
        if {"input_tokens", "cached_input_tokens"} <= values.keys():
            require(values["cached_input_tokens"] <= values["input_tokens"], "cache exceeds input")
    for field, key in (
        ("inputTokens", "input_tokens"),
        ("cachedTokens", "cached_input_tokens"),
        ("outputTokens", "output_tokens"),
    ):
        total = None
        if complete and usage and all(key in row for row in usage):
            total = sum(row[key] for row in usage)
        else:
            missing[field] = (
                "Incomplete client turn." if not complete else "Client did not expose " + key + "."
            )
        result[field] = total
    return {**result, "unavailable": missing}


def events(path, cfg, start, end, process):
    rows = 0
    observed = start
    usage = []
    failed = False
    counts = Counter()
    final = None
    separate = []
    for rows, row in lines(path):
        fields(row, "event ordinal observedNs")
        tick, event = natural(row["observedNs"]), row["event"]
        require(
            natural(row["ordinal"]) == rows and observed <= tick <= end,
            "event order or timestamp",
        )
        observed = tick
        tag = event["type"]
        if tag in {"item.started", "item.completed"}:
            fields(event, "type item")
            item = event["item"]
            kind = item["type"]
            require(
                kind in TYPES
                and (kind != "mcp_tool_call" or cfg["arm"] == "C" and item["server"] == "proven"),
                "unauthorized client tool or MCP channel",
            )
            if tag == "item.completed":
                counts[kind] += 1
                if kind == "agent_message":
                    # Preserve provenance for verbatim independent written reviews only.
                    final = digest(item["text"].encode())
        elif tag == "turn.completed":
            fields(event, "type usage")
            usage.append(event["usage"])
        else:
            fields(event, "type sha256")
            require(tag in {"turn.failed", "error"} and pin(event["sha256"]), "unknown event")
            failed |= tag == "turn.failed"
            separate.append(event)
    calls = sum(n for kind, n in counts.items() if kind not in {"agent_message", "todo_list"})
    same(
        {k: process[k] for k in ("events", "messages", "toolCalls", "usage", "turnFailed")},
        {
            "events": rows,
            "messages": counts["agent_message"],
            "toolCalls": calls,
            "usage": usage,
            "turnFailed": failed,
        },
        "client event or token totals differ",
    )
    complete = process["state"] == "submitted"
    if complete:
        require(
            not failed and natural(process["returncode"]) == 0 and usage and final,
            "unsubmitted client outcome",
        )
    return {
        "clientToolCalls": calls,
        "clientCompleted": {k: counts[k] for k in sorted(TYPES)},
        "lastMessageSha256": final,
        "events": rows,
        "errors": separate,
        "usage": usage,
        **costs(usage, complete),
    }


def method(request, arm):
    if "argv" in request:
        fields(request, "argv")
        args = request["argv"]
        require(type(args) is list and args and "mcp" not in args, "uncontrolled launcher")
        cmd = next((arg for arg in args if arg not in ("--json", "--help")), None)
        return ("help" if cmd is None else cmd if cmd in WORDS else "disallowed"), "cli"
    fields(request, "mcp handshake")
    require(arm == "C", "unauthorized MCP observation")
    msg = decode(request["mcp"].encode())
    if msg["method"] != "tools/call":
        return "discovery", "mcp"
    return METHODS.get(msg["params"]["name"], "disallowed"), "mcp"


def calls(folder, cfg, end, receipt, initial):
    records = end["observations"]
    require(
        len(records) == natural(receipt["attempted"]) <= BUDGET["toolCalls"]
        and {p.name for p in folder.glob("observation-*")}
        == {f"observation-{i:04d}" for i in range(1, len(records) + 1)},
        "missing tool record",
    )
    iterations = elapsed = 0
    seen = set()
    grouped = Counter()
    output = []
    for i, record in enumerate(records, 1):
        site = direct(folder / f"observation-{i:04d}", True)
        fields(record, "ordinal elapsedNs operation request iterations response layer exit")
        operation, layer = record["operation"], record["layer"]
        iterations += int(operation in ATTEMPTS)
        require(
            layer in ALLOWED
            and operation in WORDS | {"discovery", "help", "invalid", "disallowed"}
            and natural(record["ordinal"]) == i
            and natural(record["iterations"]) == iterations
            and elapsed <= natural(record["elapsedNs"]) <= end["elapsedNs"]
            and pin(record["request"]) not in seen
            and pin(record["response"])
            and natural(record["exit"]) in (0, 2, 3, 4, 5, 6),
            "different tool attempt",
        )
        elapsed = record["elapsedNs"]
        seen.add(record["request"])
        clock = read(site / "clock.json", canonical=True)
        same(
            clock,
            {k: v for k, v in record.items() if k not in ("response", "layer", "exit")},
            "unbound tool clock",
        )
        denied = layer == "model-boundary"
        answer = read(
            site / ("local-refusal.json" if denied else "response.json"), record["response"], True
        )
        outcome = answer["answer"]
        require(
            layer == answer["layer"] and natural(outcome["code"]) == record["exit"],
            "different tool outcome",
        )
        details = {}
        if denied:
            same(
                read(site / "denied.json", canonical=True),
                {"refusal": "model-boundary", "meter": clock},
                "wrong local refusal",
            )
            require(
                record["exit"] == 3 and not (site / "request.json").exists(), "unexpected launch"
            )
            kind = "localRefusal"
        else:
            envelope = read(site / "request.json", canonical=True)
            same(envelope["meter"], clock, "different request clock")
            packet = envelope["call"]
            require(
                identity(packet) == record["request"] and pin(packet["id"], 32), "unbound request"
            )
            request = packet["request"]
            expected, kind = method(request, cfg["arm"])
            require(operation == expected, "wrong request classification")
            help_only = "--help" in request.get("argv", [])
            if layer == "sdk" and cfg["task"] in WRITTEN:
                require(help_only or operation == "discovery", "execution on a written assignment")
            if layer == "sdk" and cfg["task"] == "AI08":
                require(operation in {"describe", "discovery", "disallowed"}, "wrong control scope")
            invocation = identity(request) if kind == "cli" else digest(request["mcp"].encode())
            details = {
                "invocationSha256": invocation,
                "attachedSha256": identity(envelope["files"]),
                "createdSha256": identity(answer["created"]) if "created" in answer else None,
                "help": help_only,
            }
            if cfg["task"] == "AI08" and operation != "discovery":
                before, during = fingerprint(initial), fingerprint(envelope["files"])
                details["edits"] = [
                    {
                        "path": name,
                        "beforeSha256": before.get(name),
                        "afterSha256": during.get(name),
                    }
                    for name in sorted(before.keys() | during.keys())
                    if before.get(name) != during.get(name)
                ]
            if "created" in answer:
                require(
                    cfg["start"] == "empty"
                    and operation == "new"
                    and not help_only
                    and layer == "sdk"
                    and record["exit"] == 0,
                    "foreign workspace creation",
                )
        display = read(site / "display.json", canonical=True)
        require(
            natural(display["code"]) == record["exit"] and display["stderr"] == outcome["stderr"],
            "different displayed reaction",
        )
        grouped[kind] += 1
        output.append(
            {
                **record,
                **details,
                "channel": kind,
                "stdoutSha256": digest(outcome["stdout"].encode()),
                "displaySha256": identity(display),
            }
        )
    require(iterations == natural(receipt["iterations"]) <= BUDGET["iterations"], "iteration count")
    return {
        "toolCalls": len(records),
        "iterations": iterations,
        "channels": dict(grouped),
        "requests": output,
        "observationsSha256": identity(records),
    }


def hosted(cfg, archive, control, accepted_path):
    where = archive["acquisition"]
    worker, artifact = where["worker"], where["artifact"]
    number = natural(where["run"], 1)
    job = natural(worker["id"], 1)
    start, stop, created = (
        datetime.fromisoformat(value)
        for value in (worker["started_at"], worker["completed_at"], where["runCreated"])
    )
    sdk = cfg["sdk"]
    require(
        archive["format"] == "proven.trial.archive.v1"
        and archive["assignment"] == identity(cfg)
        and where["control"] == control
        and where["runUrl"] == "https://github.com/hculap/Proven/actions/runs/" + str(number)
        and worker["name"] == "session (" + cfg["trial"] + ")"
        and worker["conclusion"] == "success"
        and "ubuntu-24.04" in worker["labels"]
        and created.tzinfo
        and start.tzinfo
        and stop.tzinfo
        and created <= start <= stop
        and natural(artifact["id"], 1)
        and natural(artifact["size_in_bytes"], 1)
        and artifact["name"] == "trial-" + cfg["trial"] + "-1"
        and artifact["digest"].startswith("sha256:")
        and pin(artifact["digest"][7:])
        and natural(archive["files"], 1)
        and pin(archive["manifest"])
        and pin(archive["archiveSha256"])
        and all(
            archive["sdk"][key] == sdk[key]
            for key in ("cliSha256", "compilerSha256", "sdkLockSha256")
        )
        and archive["sdk"]["sourceRevision"] == sdk["identity"]["revision"],
        "wrong hosted worker, SDK, control or artifact",
    )
    retained = accepted_path.parent / "host/session.tar.zst"
    if retained.exists() or retained.is_symlink():
        require(sha(retained) == archive["archiveSha256"], "host archive changed")
    return {
        **where,
        "workerUrl": where["runUrl"] + "/job/" + str(job),
        "hostQueueMs": int((start - created).total_seconds() * 1000),
        "archiveSha256": archive["archiveSha256"],
        "checksumsSha256": archive["manifest"],
        "raw": "REHASHED" if retained.exists() else "ARCHIVE_RECEIPT_ONLY",
    }


def measured(folder, cell, cfg, pack, schedule_pin, frozen, control, archive_path, archive):
    require(control is not None, "unissued attempt")
    hosted_observation = hosted(cfg, archive, control, archive_path)
    files = {key: sha(folder / key) for key in CLIENT}
    measurement = {key: files[key] for key in CAPTURE}
    actual, start, end, submission, receipt = [
        read(folder / name, canonical=True) for name in CAPTURE
    ]
    same(actual, cfg, "unrelated assignment")
    process = read(folder / "process.json", canonical=True)
    ready = read(folder / "ready.json", canonical=True)
    if "preparationSha256" in cfg:
        hosted_observation["preparation"] = preparation.receipt(
            cfg, archive["preparation"], ready["time"]
        )
    else:
        require("preparation" not in archive, "unexpected preparation on historical worker")
    launch = read(folder / "controller.json", canonical=True)
    harness = cfg["client"]
    initial = visible(pack["application"], cfg["arm"])
    final = submission["files"]
    same(read(folder / "initial.json", canonical=True), initial, "unmatched initial project")
    require(
        files["changes.patch"] == digest(delta(initial, final))
        and files["prompt.txt"] == digest(pack["prompt"].encode())
        and harness["pack"] == identity(pack),
        "wrong initial task, changes or submitted files",
    )
    probe = {
        "clientSha256": harness["binary"],
        "hostSha256": harness["host"],
        "cwd": "/work",
        "isolation": "pass",
        "network": "denied",
        "profileSha256": harness["permissions"],
    }
    same(read(folder / "probe.json", canonical=True), probe, "wrong permission probe")
    queue = natural(launch["queueAndInstallNs"])
    opened = natural(launch["operatorOpenedNs"], 1)
    same(
        launch,
        {
            "trial": cfg["trial"],
            "controller": cfg["source"],
            "harness": harness,
            "permissionProbe": probe,
            "queueAndInstallNs": queue,
            "operatorOpenedNs": opened,
            "login": "ChatGPT",
            "workspace": fingerprint(initial),
            "sdk": identity(cfg["sdk"]),
            "command": [
                "exec",
                "--ephemeral",
                "--json",
                "--no-subagents",
                "--skip-git-repo-check",
                "--model",
                harness["model"],
                "-",
            ],
            "humanInterventions": 0,
        },
        "unexpected client launch, workspace, login or intervention",
    )
    active = natural(end["elapsedNs"])
    duration = BUDGET["activeSeconds"] * 10**9
    require(
        frozen
        < opened
        <= natural(start["start"])
        <= natural(end["end"])
        <= natural(start["deadline"])
        and natural(ready["time"]) <= start["start"]
        and ready["ready"] == identity(cfg)
        and ready["job"] == str(hosted_observation["run"])
        and start["deadline"] == start["start"] + duration
        and active <= duration
        and cfg["trial"] == end["trial"]
        and end["state"] == submission["finish"] == process["state"]
        and end["state"] in {"submitted", "timeout", "infrastructure", "interrupted"}
        and end["source"] == identity(final)
        and submission["record"] == identity(end)
        and receipt["recorded"] == identity(submission),
        "unrelated completion, clock or budget",
    )
    usage = events(folder / "events.jsonl", cfg, start["start"], end["end"], process)
    tools = calls(folder, cfg, end, receipt, initial)
    same(
        archive["client"],
        {
            "measurementSha256": identity(measurement),
            "clientFiles": files,
            "toolCalls": usage["clientToolCalls"],
            "usage": usage["usage"],
            "controllerOpenedNs": opened,
            "queueAndInstallNs": queue,
            "interventions": 0,
            "cell": cell,
            "schedule": schedule_pin,
            "pack": identity(pack),
        },
        "different authenticated client files or clock",
    )
    same(
        archive["candidate"],
        {
            "trial": cfg["trial"],
            "state": end["state"],
            "clock": start,
            "end": end["end"],
            "elapsedNs": active,
            "calls": tools["toolCalls"],
            "iterations": tools["iterations"],
            "frames": 6 + 2 * tools["toolCalls"],
            "source": end["source"],
            "receipt": identity(receipt),
            "observations": tools["observationsSha256"],
        },
        "hosted submission or observation record changed",
    )
    return {
        "clientFiles": files,
        "measurementSha256": identity(measurement),
        "sourceSha256": end["source"],
        "initialSha256": identity(initial),
        "ready": ready,
        "start": start["start"],
        "deadline": start["deadline"],
        "end": end["end"],
        "operatorOpenedNs": opened,
        "state": end["state"],
        "exit": process["returncode"],
        "stderrSha256": pin(process["stderrDigest"]),
        "warnings": process["warnings"],
        "queueAndInstallNs": queue,
        "elapsedNs": active,
        "wallMs": queue // 10**6 + active // 10**6,
        "queueMs": queue // 10**6,
        "host": hosted_observation,
        **usage,
        **tools,
    }, final
