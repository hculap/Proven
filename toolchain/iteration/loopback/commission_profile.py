"""One disposable, unsigned library construction. Never a source of approval."""

import hashlib
import json
import re

MARKER = b"commission-library-01\n"
COMMAND = ["/sdk/bin/proven", "--operator-commission-library"]
MIRROR = "/sdk/lib/worker/upstream/rattle"
WORKER = "/sdk/lib/worker/engine"
CLIENT = "c5ab771a1c61393e8863e073ed43a2fd4f80b252519f911fd3db9b9ff4845fee"
ENGINE = "c98f560f8c7029dd5d1f641c8505fe7cba04a125c14ee5702c1d6dfc38f44af8"
PRISTINE = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
INPUTS = "ba60999043a9f63f81756dd04872c157bb5663548e99c6c255111fa77cc47188"
PROPOSAL = "4a60658ed1d538bec8b206d508a3174ca138ec7e0506d4e9baa18482df2115be"
UPSTREAM = "ab82678031147226bd154adfe38bf514fc37fcb2dca499ba9184640a16ccba2a"
OVERLAY = "d3e89413272ad1a6ee8acaf27ee01e58145e4c7ebfcae971e3b9b27d7a13136d"
CONFIG = ("MODULE.bazel", "MODULE.bazel.lock", ".bazelversion", ".bazelrc")
TOOLS = {
    "probes.py", "probe.py", "hostcost.py", "handoff_observer.py", "chain.py", "run.py",
    "rust_run.py", "rust_receipts.py", "subjects.py", "cases.py", "commission.py",
    "commission_profile.py",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def encode(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checksum(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "invalid digest")
    return value


def settings(pin):
    return {"format": "proven.worker-commission.v1", "releaseCredit": False, "mode": "cold",
            "inputsSha256": INPUTS, "componentsSha256": checksum(pin),
            "clientSha256": CLIENT, "engineSha256": ENGINE}


def check(plan, marker, lock, components):
    _enrolled(plan, marker, lock, components, None)


def _enrolled(plan, marker, lock, components, restoration):
    probe = plan["loopbackProbe"]
    pin = sha(encode(components) + b"\n")
    restoring = restoration is not None
    expected = settings(pin)
    if restoring:
        expected["mode"] = "restore"
        require(encode(plan["workerRestoration"]) == encode(restoration), "different restoration grant")
    require(marker == (b"commission-restore-01\n" if restoring else MARKER)
            and plan["inputs"]["experiment.txt"] == sha(marker)
            and plan["inputs"].keys() == {*CONFIG, "edit.json", "experiment.txt"}
            and all(checksum(h) for h in plan["inputs"].values())
            and plan.keys() == {"format", "session", "controller", "revision", "sdkLockSha256",
                                "cliSha256", "inputs", "sealedSdk", "loopbackProbe", "rustPeer",
                                "workerCommission", "signed", "releaseCredit"}
                            | ({"workerRestoration"} if restoring else set())
            and plan["signed"] is plan["releaseCredit"] is False
            and plan["format"] == "proven.iteration.v1"
            and plan["revision"] == plan["controller"] == lock["origin"]["sourceRevision"]
            and re.fullmatch("[0-9a-f]{40}", plan["revision"])
            and re.fullmatch(r"gh-[1-9][0-9]*-1", plan["session"])
            and checksum(plan["cliSha256"]) and checksum(plan["sdkLockSha256"])
            and encode(plan["workerCommission"]) == encode(expected)
            and encode(plan["sealedSdk"]) == encode({"format": "proven.sealed-sdk.v1", "releaseCredit": False})
            and encode(plan["rustPeer"]) == encode({"format": "proven.rust-peer.v1", "releaseCredit": False,
                                                    "project": "hello"})
            and probe.keys() == {"format", "releaseCredit", "tools"}
            and probe["format"] == "proven.loopback-probe.v1" and probe["releaseCredit"] is False
            and probe["tools"].keys() == TOOLS | ({"restore_run.py", "restore_profile.py"} if restoring else set())
            and all(checksum(p) for p in probe["tools"].values()),
            "wrong sealed library commissioning enrollment")
    components_scope(lock, components, pin)


def components_scope(lock, components, pin):
    specs = components["plan"]
    require(sha(encode(specs) + b"\n") == PROPOSAL
            and specs["clientSha256"] == CLIENT and specs["engineSha256"] == ENGINE
            and encode(components) == encode({
                "format": "proven.worker-components.v1", "releaseCredit": False,
                "plan": specs, "planSha256": PROPOSAL, "pristineCompilerSha256": PRISTINE,
                "upstreamSha256": UPSTREAM, "mirrorSha256": OVERLAY,
            }), "different compiler proposal")
    entries = lock["entries"]
    for path, digest, execute in (
        ("lib/upstream/rattle/build/rattle", PRISTINE, True),
        ("lib/worker/upstream/rattle/build/rattle", CLIENT, True),
        ("lib/worker/engine", ENGINE, True), ("share/locks/worker.json", pin, False),
    ):
        require(encode(entries[path]) == encode({"kind": "file", "executable": execute,
                                              "sha256": digest}), "different measured compiler")
    for prefix, expected in (("lib/upstream/", UPSTREAM), ("lib/worker/upstream/", OVERLAY)):
        region = {k[len(prefix):]: v for k, v in entries.items() if k.startswith(prefix)}
        require(sha(encode(region)) == expected, "different measured library tree")
