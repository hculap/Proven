"""Measure an unchanged signed SDK in one fresh, disconnected Linux guest."""

import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from common import capture, fresh, hosted, read, require, sha, tree, write

from toolchain.iteration import assignment, controls
from toolchain.trials import release_import as release
from toolchain.trials.channel import canonical, write_once

BASE = REPO / "out/iteration"
EVIDENCE = BASE / "evidence"
STATE = BASE / "state"
RESULT = EVIDENCE / "result"
CONTROLS = EVIDENCE / "controls"
SUITES = REPO / "tests/sdk/iteration"
FIXTURE = REPO / "toolchain/cli/hello-control.json"


def audit_argv(doc, suite, evidence, state):
    return [
        "/usr/bin/python3",
        "-IBS",
        SUITES / "audit.py",
        "--state",
        state,
        "--out",
        evidence / "result",
        "--controls",
        evidence / "controls",
        "--plan-sha256",
        sha(evidence / "controls/plan.json"),
        "--manifest",
        evidence / "manifest.json",
        "--manifest-sha256",
        doc["sdk"]["release"]["manifestSha256"],
        "--sdk-lock",
        evidence / "sdk.lock.json",
        "--suite",
        suite,
    ]


def inputs(doc, worker):
    require(
        (EVIDENCE / "request.json").read_bytes() == assignment.public(doc)
        and sha(FIXTURE) == doc["sdk"]["fixtureSha256"]
        and not {"GH_TOKEN", "GITHUB_TOKEN"} & os.environ.keys(),
        "unexpected credential, fixture or assignment change",
    )
    prior = read(EVIDENCE / "worker.json")
    require(
        prior.keys() == worker.keys()
        and all(prior[k] == v for k, v in worker.items() if k != "timeNs")
        and prior["timeNs"] <= worker["timeNs"],
        "different source or worker",
    )


def exercise(doc, worker):
    sdk, manifest, before = release.install(doc, BASE, EVIDENCE)
    pinned = doc["sdk"]
    require(
        sha(EVIDENCE / "manifest.json") == pinned["release"]["manifestSha256"]
        and sha(EVIDENCE / "sdk.lock.json") == pinned["sdkLockSha256"]
        and manifest["source"]["revision"] == pinned["identity"]["revision"]
        and manifest["cliSha256"] == pinned["cliSha256"],
        "installed source or release does not match the operator assignment",
    )
    plan = controls.prepare(EVIDENCE, sdk, doc, worker["runId"])
    require(
        read(CONTROLS / "plan.json", plan)["oracleSha256"] == doc["oracleSha256"],
        "wrong oracle in measurement plan",
    )
    fresh(STATE)
    fresh(STATE / "tmp")
    fresh(RESULT)
    try:
        job = capture(
            EVIDENCE,
            "guest",
            [
                "/bin/bash",
                "-p",
                SUITES / "guest.sh",
                sdk,
                CONTROLS,
                STATE,
                RESULT,
                worker["suite"],
                plan,
            ],
            markers=True,
            allow=(0, 5, 6),
        )
    finally:
        after = release.package.inspect(sdk, manifest, EVIDENCE / "sdk.lock.json")
        # release.install emits canonical JSON for before.json. Preserve a
        # byte-for-byte comparison across independently measured inventories.
        write_once(EVIDENCE / "after.json", canonical(after))
        require(
            after == before
            and sha(CONTROLS / "plan.json") == plan
            and tree(CONTROLS) == read(EVIDENCE / "controls.json"),
            "installation or measurement policy changed",
        )
    record = {
        "format": "proven.iteration.exercise.v1",
        "requestSha256": sha(EVIDENCE / "request.json"),
        "planSha256": plan,
        "worker": read(EVIDENCE / "worker.json"),
        "guest": job,
        "sessionSha256": sha(RESULT / "session.json"),
    }
    write(EVIDENCE / "exercise.json", record)
    require(job["exit"] in (0, 5), "incomplete guest run")


def audit(doc, worker):
    record = read(EVIDENCE / "exercise.json")
    require(
        record["sessionSha256"] == sha(RESULT / "session.json")
        and record["requestSha256"] == sha(EVIDENCE / "request.json")
        and record["worker"] == read(EVIDENCE / "worker.json")
        and record["planSha256"] == sha(CONTROLS / "plan.json")
        and tree(CONTROLS) == read(EVIDENCE / "controls.json")
        and read(EVIDENCE / "after.json") == read(EVIDENCE / "before.json"),
        "measurement inputs or observations changed",
    )
    results = capture(
        EVIDENCE,
        "audit",
        audit_argv(doc, worker["suite"], EVIDENCE, STATE),
        allow=(0, 5, 6),
    )
    review = read(EVIDENCE / "audit/stdout")
    require(
        review["format"] == "proven.iteration.audit.v1"
        and review["status"] == "OBSERVED"
        and review["planSha256"] == record["planSha256"]
        and review["requirementsSha256"] == doc["requirementsSha256"]
        and review["manifestSha256"] == doc["sdk"]["release"]["manifestSha256"]
        and review["session"] == worker["runId"]
        and review["suites"].keys() == {worker["suite"]}
        and review["revision"] == doc["sdk"]["identity"]["revision"]
        and results["exit"] == record["guest"]["exit"] == 0,
        "timing overrun, different release or disagreement in the measured observations",
    )
    print(
        "Independently replayable iteration observations",
        sha(EVIDENCE / "audit/stdout"),
    )


def main(action):
    doc = assignment.current()
    worker = {**hosted(), "suite": os.environ["SUITE"]}
    if action == "fetch":
        write(EVIDENCE / "worker.json", worker)
        shutil.copyfile(REPO / assignment.POLICY, EVIDENCE / "request.json")
        return release.fetch(doc, BASE, EVIDENCE)
    inputs(doc, worker)
    require(action in ("exercise", "audit"), "unknown iteration action")
    if action == "exercise":
        return exercise(doc, worker)
    return audit(doc, worker)


if __name__ == "__main__":
    os.umask(0o077)
    main(sys.argv[1])
