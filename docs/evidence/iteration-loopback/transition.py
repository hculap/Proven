"""Read-only supplement for authenticated guest records, independent of live helpers.

The external controller authenticates captured bytes, the original appliance
attestation, SDK seal, unique command schedule, BEP identities and action logs.
This join checks only the additional process, namespace and shutdown links.
"""

import json
import re

PROFILE = "proven.loopback-probe.v1"
STEPS = ("cold-graph", "cold", "changed-graph", "changed", "shutdown")
CAPS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")


def need(ok):
    if not ok:
        raise ValueError("incomplete or inconsistent loopback handoff")


def same(left, right):
    def canonical(data):
        return json.dumps(data, sort_keys=True, allow_nan=False, separators=(",", ":"))

    need(canonical(left) == canonical(right))


def integer(i):
    need(type(i) is int and i > 0)
    return i


def pin(value):
    need(type(value) is str and re.fullmatch("[a-f0-9]{64}", value))
    return value


def namespace(value, name):
    need(re.fullmatch(rf"{name}:\[[1-9][0-9]*\]", value))
    return value


def review(
    guard,
    armed,
    closed,
    admission,
    transports,
    *,
    plan_sha,
    plan,
    helper_pins,
    python_sha,
    java_sha,
    stderr_sha,
):
    """Supply externally authenticated, duplicate-free JSON and independent pins."""
    need(
        plan["format"] == "proven.iteration.v1"
        and plan["signed"] is False
        and plan["releaseCredit"] is False
    )
    config = plan["loopbackProbe"]
    same(sorted(config), ["format", "releaseCredit", "tools"])
    need(config["format"] == PROFILE and config["releaseCredit"] is False)
    common = {"format": PROFILE, "releaseCredit": False, "planSha256": pin(plan_sha)}
    profile = {
        **common,
        "tools": config["tools"],
        "pythonSha256": pin(python_sha),
        "handoffSha256": pin(helper_pins["handoff.py"]),
    }
    for name in ("run.py", "peer.py", "handoff_observer.py"):
        pin(config["tools"][name])
    need(
        guard["format"] == "proven.iteration.appliance.v1"
        and guard["releaseCredit"] is False
        and guard["suite"] == "endpoint"
        and guard["planSha256"] == plan_sha
    )
    same(guard["observer"], ["/operator/tools/run.py", "endpoint", plan_sha])
    same(guard["applianceFiles"], helper_pins)
    process = guard["process"]
    same(
        process,
        {
            **{k: "0" * 16 for k in CAPS},
            "uid": integer(process["uid"]),
            "gid": integer(process["gid"]),
            "TracerPid": "0",
            "NoNewPrivs": "1",
        },
    )
    outer, observer, peer = armed["tasks"]
    same(
        armed,
        {
            **profile,
            "stage": "armed",
            "suite": "endpoint",
            "process": process,
            "tasks": [outer, observer, peer],
            "atNs": integer(armed["atNs"]),
        },
    )
    mount = namespace(guard["namespace"], "mnt")
    custody = {"namespace": mount, "mount": guard["mount"]}
    outer_id = namespace(outer["pidNamespace"], "pid")
    inner_id = namespace(observer["pidNamespace"], "pid")
    app = namespace(observer["network"], "net")
    builder = namespace(peer["network"], "net")
    need(outer_id != inner_id and app != builder)
    init, inner = map(integer, observer["ids"])
    worker, remote = map(integer, peer["ids"])
    need(inner == 1 and remote > 1 and len({init, worker, 1}) == 3)
    seen = set()
    for task in (observer, peer):
        seen.add(namespace(task["stdin"], "socket"))
    need(len(seen) == 2)

    def verify_task(item, ids, parent, pidns, net, stdin):
        same(
            item,
            {
                "ids": ids,
                "parent": parent,
                "pidNamespace": pidns,
                "network": net,
                "mount": mount,
                "process": process,
                "groups": [process["gid"]],
                "stdin": stdin,
                "start": integer(item["start"]),
            },
        )

    verify_task(outer, [1], 0, outer_id, app, None)
    verify_task(observer, [init, 1], 1, inner_id, app, observer["stdin"])
    verify_task(peer, [worker, remote], 1, inner_id, builder, peer["stdin"])
    previous = integer(guard["finishedNs"])

    def advance(stamp):
        nonlocal previous
        need(integer(stamp) > previous)
        previous = stamp

    advance(armed["atNs"])

    def check(frame, server=None, exit_pair=None, exit_ns=None):
        advance(frame["atNs"])
        same(
            frame,
            {
                **profile,
                "atNs": frame["atNs"],
                "observer": {**observer, "ids": [1], "parent": 0},
                "peer": {**peer, "ids": [remote], "parent": 0},
                "custody": custody,
                "serviceListeners": [],
                "buildListeners": [] if server is None else [server["listener"]],
                "server": server,
                "javaExit": exit_pair,
                "javaExitObservedNs": exit_ns,
            },
        )

    check(admission)
    need(tuple(row["name"] for row in transports) == STEPS)
    server = transports[0]["identity"]["server"]
    same(sorted(server), ["exe", "javaSha256", "listener", "pid", "task"])
    pid = integer(server["pid"])
    need(pid not in (1, remote) and server["javaSha256"] == pin(java_sha))
    verify_task(server["task"], [pid], 1, inner_id, builder, None)
    listener = server["listener"]
    match = re.fullmatch(r"(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})", listener["address"])
    need(
        match
        and int(match[2]) <= 65535
        and server["exe"].startswith("/")
        and not server["exe"].endswith(" (deleted)")
    )
    same(
        listener,
        {
            "address": listener["address"],
            "inode": integer(listener["inode"]),
            "family": "tcp6" if match[1] == "[::1]" else "tcp",
        },
    )
    for row in transports:
        expected = {"commandSha256", "name", "sentNs", "receivedNs", "releaseCredit"}
        if row["name"] == "shutdown":
            expected.add("drain")
        else:
            expected.update({"identity", "eventsSha256", "server"})
            pin(row["eventsSha256"])
        need(set(row) == expected)
        pin(row["commandSha256"])
        need(row["releaseCredit"] is False)
        advance(row["sentNs"])
        advance(row["receivedNs"])
        if row["name"] != "shutdown":
            same(
                row["server"],
                {"address": listener["address"], "server_pid": pid, "java_sha256": java_sha},
            )
            check(row["identity"], server)
            continue
        drain = row["drain"]
        require_exit = integer(drain["drained"]["javaExitObservedNs"])
        need(row["sentNs"] <= require_exit <= drain["drained"]["atNs"])
        check(drain["drained"], None, [pid, 0], require_exit)
        same(
            drain,
            {
                "drained": drain["drained"],
                "onlyObserver": True,
                "serverObserved": True,
                "atNs": drain["atNs"],
                "peerLogSha256": pin(stderr_sha),
                "releaseCredit": False,
            },
        )
        advance(drain["atNs"])
    same(
        closed,
        {
            **common,
            "stage": "closed",
            "suite": "endpoint",
            "atNs": closed["atNs"],
            "reaped": [[worker, 0], [init, 0]],
        },
    )
    advance(closed["atNs"])
    return {
        **common,
        "applicationNetwork": app,
        "buildNetwork": builder,
        "serverPid": pid,
        "address": listener["address"],
        "orderedExit": True,
    }
