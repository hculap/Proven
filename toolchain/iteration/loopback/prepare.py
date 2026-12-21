"""Hosted, unsigned engineering exercise for the dual loopback boundary."""

import shutil
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from common import capture, fresh, parse, read, require, sha, tree, write

from toolchain.iteration.controls import FIXTURE
from toolchain.iteration.appliance.review_lease import review as review_lease

TOOLS = [
    REPO / "tests/sdk/probes.py",
    HERE.parent / "probe.py",
    HERE.parent / "hostcost.py",
    HERE / "handoff_observer.py",
    HERE / "peer.py",
    HERE / "chain.py",
    HERE / "run.py",
]
PROFILE = "proven.loopback-probe.v1"


def exercise(root, sdk, build, manifest, session, controller):
    out = root / "evidence"
    controls = fresh(out / "controls")
    for path in (".bazelversion", ".bazelrc", "MODULE.bazel", "MODULE.bazel.lock"):
        shutil.copyfile(REPO / path, controls / path)
    shutil.copyfile(FIXTURE, controls / "edit.json")
    (controls / "experiment.txt").write_text("loopback-02\n")
    inputs = {
        "format": "proven.iteration.v1",
        "session": session,
        "controller": controller,
        "revision": manifest["source"]["revision"],
        "sdkLockSha256": manifest["sdkLockSha256"],
        "cliSha256": manifest["cliSha256"],
        "inputs": tree(controls),
        "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
        "loopbackProbe": {
            "format": PROFILE,
            "tools": {p.name: sha(p) for p in TOOLS},
            "releaseCredit": False,
        },
        "signed": False,
        "releaseCredit": False,
    }
    require(
        build["signed"] is False
        and len(TOOLS) == len(inputs["loopbackProbe"]["tools"])
        and build["identity"]["revision"] == inputs["revision"]
        and build["sdkLockSha256"] == inputs["sdkLockSha256"],
        "different package",
    )
    pin = write(controls / "plan.json", inputs)
    before = tree(controls)
    write(out / "controls.json", before)
    raw = fresh(out / "result")
    state = fresh(root / "state")
    fresh(state / "tmp")
    try:
        job = capture(
            out,
            "guest",
            [
                "/bin/bash",
                "-p",
                HERE / "guest.sh",
                sdk,
                controls,
                state,
                raw,
                "endpoint",
                pin,
            ],
            allow=(0, 1, 5, 6),
            markers=True,
        )
    finally:
        require(tree(controls) == before, "different controls")
    require(job["exit"] == 0, "incomplete loopback observation")
    log = (out / "guest" / "stdout").read_bytes().splitlines()
    require(len(log) >= 4, "missing enrollment records")
    measurement = review_lease(
        *(parse(line) for line in log[:3]),
        plan=inputs,
        plan_sha=pin,
        lease_sha=sha(HERE.parent / "appliance/lease.py"),
    )
    write(out / "lease-review.json", measurement)
    for label in ("new", "generate-baseline", "generate-edited", "generate-broken", "generate-repair"):
        command = read(raw / label / "command.json")
        require(
            command["argv"][0] == "/sdk/bin/proven"
            and command["environment"]["PROVEN_SEALED_SDK"] == "1"
            and command["exit"] == 0,
            "unexpected CLI custody profile",
        )
    result = read(raw / "findings.json")
    require(
        result["releaseCredit"] is False
        and result["format"] == PROFILE
        and result["planSha256"] == pin
        and result["commands"]
        == [
            "baseline-graph",
            "upstream",
            "baseline",
            "edited-graph",
            "edited",
            "broken-graph",
            "broken",
            "repair-graph",
            "repair",
            "shutdown",
        ]
        and sorted(result["history"]) == ["baseline", "broken", "edited", "repair"],
        "different experiment",
    )
    print(
        "Commissioning observation only",
        {k: v["elapsedNs"] for k, v in result["history"].items()},
        "ns",
        flush=True,
    )
    return 0
