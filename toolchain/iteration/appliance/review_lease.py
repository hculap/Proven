"""Read-only supplement for a trusted controller's complete admission replay.

Supply duplicate-free, externally authenticated guard, leased and armed records.
All ordinary guard and active transport checks remain required separately.
"""

import hashlib
import json
import os
import re

PROFILE = "proven.sealed-sdk.v1"


def expect(condition):
    if not condition:
        raise ValueError("unrelated sealed SDK enrollment")


def encode(value):
    return (
        json.dumps(
            value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode()
        + b"\n"
    )


def exact(actual, expected):
    expect(encode(actual) == encode(expected))


def positive(value):
    expect(type(value) is int and value > 0)
    return value


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def mount(row, path, executable):
    fields = row.split(" ")
    expect(
        len(fields) == 11
        and fields[3:5] == ["/", path]
        and fields[6:10] == ["unbindable", "-", "tmpfs", "tmpfs"]
    )
    expect(re.fullmatch(r"[1-9][0-9]*", fields[0]) and re.fullmatch(r"[1-9][0-9]*", fields[1]))
    expect(re.fullmatch(r"0:[1-9][0-9]*", fields[2]))
    flags = fields[5].split(",")
    expect({"nosuid", "nodev"} <= set(flags) and ("noexec" in flags) is not executable)
    for opts in (flags, fields[10].split(",")):
        expect(opts[0] == "ro" and "rw" not in opts)
    return fields[0], fields[1], os.makedev(*map(int, fields[2].split(":")))


def review(guard, leased, armed, *, plan, plan_sha, lease_sha):
    expect(all(re.fullmatch("[0-9a-f]{64}", value) for value in (plan_sha, lease_sha)))
    expect(
        plan["signed"] is False
        and plan["releaseCredit"] is False
        and plan["format"] == "proven.iteration.v1"
    )
    exact(plan["sealedSdk"], {"format": PROFILE, "releaseCredit": False})
    expect(
        plan["loopbackProbe"]["format"] == "proven.loopback-probe.v1"
        and plan["loopbackProbe"]["releaseCredit"] is False
    )
    expect(
        guard["planSha256"] == armed["planSha256"] == plan_sha
        and guard["applianceFiles"]["lease.py"] == lease_sha
    )
    expect(
        guard["suite"] == armed["suite"]
        and guard["suite"] in ("endpoint", "domain")
        and armed["stage"] == "armed"
    )
    exact(guard["observer"], ["/operator/tools/run.py", guard["suite"], plan_sha])
    inventory = guard["inventory"]
    for field in ("cliSha256", "sdkLockSha256", "revision"):
        exact(inventory[field], plan[field])
    _, observer, _ = armed["tasks"]
    exact(guard["process"], observer["process"])
    expect(observer["ids"][1] == 1 and observer["mount"] == guard["namespace"])
    sdk_id, parent, dev = mount(guard["mount"], "/sdk", True)
    rec_id, other, seal_dev = mount(leased["sealedMount"], "/operator/lease", False)
    expect(dev != seal_dev and parent == other and sdk_id != rec_id)
    facts = leased["measurement"]
    expect(re.fullmatch(r"user:\[[1-9][0-9]*\]", facts["userNamespace"]))
    expected = {
        "format": PROFILE,
        "releaseCredit": False,
        "suite": guard["suite"],
        "planSha256": plan_sha,
        "sdkLockSha256": plan["sdkLockSha256"],
        "cliSha256": plan["cliSha256"],
        "entries": positive(inventory["members"] - 2),
        "uid": guard["process"]["uid"],
        "gid": guard["process"]["gid"],
        "sdkMount": guard["mount"],
        "sdkDevice": dev,
        "sdkInode": positive(facts["sdkInode"]),
        "mountNamespace": guard["namespace"],
        "pidNamespace": observer["pidNamespace"],
        "network": observer["network"],
        "userNamespace": facts["userNamespace"],
        "observerStart": observer["start"],
        "pythonSha256": armed["pythonSha256"],
    }
    cold = leased["cold"]
    begin = positive(cold["startNs"])
    stop = positive(cold["stopNs"])
    expect(
        positive(guard["finishedNs"])
        < begin
        < stop
        < positive(leased["atNs"])
        < positive(armed["atNs"])
    )
    exact(
        leased,
        {
            "format": PROFILE,
            "stage": "leased",
            "releaseCredit": False,
            "planSha256": plan_sha,
            "measurement": expected,
            "sealedMount": leased["sealedMount"],
            "atNs": leased["atNs"],
            "cold": {
                "argv": ["/sdk/bin/proven", "--operator-measure-sealed-sdk"],
                "environment": {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin"},
                "startNs": begin,
                "stopNs": stop,
                "exit": 0,
                "stdoutSha256": digest(encode(expected)),
                "stderrSha256": digest(b""),
            },
        },
    )
    return {
        "coldElapsedNs": stop - begin,
        "measurementSha256": cold["stdoutSha256"],
        "releaseCredit": False,
    }
