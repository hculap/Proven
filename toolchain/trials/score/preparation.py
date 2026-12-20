"""Independent, data-only reconstruction of the new study preparation.

No imports from the scheduler, launcher, study worker or SDK.
"""

import hashlib
import json
import re

MARKER = "toolchain/trials/preparation.json"
POLICY = "d582f365aaee402c544cc53f4b736e9445ab5b7e3f0271fd144d120a5ec5097e"
OLD_TAGS = {"sdk-v0.1.0-r1", "sdk-v0.1.1-r2", "sdk-v0.1.2-r3", "sdk-v0.1.3-r4"}


def encode(value):
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode()
        + b"\n"
    )


def identity(value):
    return hashlib.sha256(encode(value)).hexdigest()


def require(value):
    if not value:
        raise ValueError("unmatched study preparation")


def method(tracked, sdk):
    if tracked is None:
        require(sdk["release"]["tag"] in OLD_TAGS)
        return {}
    require(
        tracked == POLICY
        and sdk["signed"] is True
        and re.fullmatch("[0-9a-f]{64}", sdk["release"]["starterSha256"])
    )
    return {"preparationSha256": POLICY}


def receipt(cfg, observed, ready):
    """Match the archived, independently authenticated pre-ready action."""
    sdk = cfg["sdk"]
    release = sdk["release"]
    require(
        sdk["signed"] is True
        and cfg["warmup"] is True
        and cfg["preparationSha256"] == POLICY
        and type(ready) is type(observed["start"]) is type(observed["end"]) is int
        and 0 < observed["start"] <= observed["end"] <= ready
        and re.fullmatch("p-[0-9a-f]{32}", observed["runId"])
        and re.fullmatch("[0-9a-f]{64}", release["starterSha256"])
    )
    names = {
        f"dev/{index}/{suffix}"
        for index in (0, 1)
        for suffix in (
            "attempt.json",
            "events.jsonl",
            "launch.command.json",
            "launch.metrics.json",
            "launch.exit",
            "launch.log",
            "spawns.json",
            "stdout",
        )
    }
    names.add("development.json")
    records = observed["records"]
    require(
        type(records) is dict
        and records.keys() == names
        and all(re.fullmatch("[0-9a-f]{64}", d) for d in records.values())
        and records["dev/0/attempt.json"] != records["dev/1/attempt.json"]
        and records["dev/0/launch.command.json"] != records["dev/1/launch.command.json"]
        and all(
            records[f"dev/{i}/launch.exit"] == hashlib.sha256(b"0\n").hexdigest()
            for i in (0, 1)
        )
    )
    probe = {
        "profile": "starter",
        "project": "warmup",
        "arm": "calibration",
        "task": "calibration",
        "start": "supplied",
        "commandSeconds": 1200,
        "sdk": sdk,
        "trial": cfg["trial"],
        "source": cfg["source"],
    }
    expected = {
        "format": "proven.warmup.v2",
        "preparationSha256": POLICY,
        "targets": ["//app:hello.dev", "//app:hello.tests.dev"],
        "userCacheBefore": "empty",
        "userCacheAfter": "empty",
        "assignment": identity(cfg),
        "starter": release["starterSha256"],
        "toolchain": identity(probe),
        "runId": observed["runId"],
        "start": observed["start"],
        "end": observed["end"],
        "records": records,
        "sharedOutputs": [],
    }
    require(encode(observed) == encode(expected))
    return {
        "receiptSha256": identity(expected),
        "runId": observed["runId"],
        "start": observed["start"],
        "end": observed["end"],
        "preparationSha256": POLICY,
        "userCache": "empty",
    }
