"""Collect real installed developer fault observations on a fresh isolated runner."""

import os
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import control
import hosted_signed as signed
from common import capture, fresh, hosted, read, require, sha, tree, write

from toolchain.trials import release_import as release
from toolchain.trials.channel import canonical, write_once

BASE = signed.BASE
EV = signed.EVIDENCE
STATE = signed.STATE
RESULT = signed.RESULT
CONTROLS = signed.CONTROLS
TESTS = control.REPO / control.GUEST


def exercise(doc, worker):
    sdk, manifest, before = release.install(doc, BASE, EV)
    pinned = doc["sdk"]
    require(
        sha(EV / "manifest.json") == pinned["release"]["manifestSha256"]
        and sha(EV / "sdk.lock.json") == pinned["sdkLockSha256"]
        and manifest["source"]["revision"] == pinned["identity"]["revision"]
        and manifest["cliSha256"] == pinned["cliSha256"],
        "installed source or release does not match the operator assignment",
    )
    args = SimpleNamespace(
        out=EV,
        session=worker["runId"],
        fixture=signed.FIXTURE,
        fixture_sha256=pinned["fixtureSha256"],
        operator=None,
        operator_sha256=None,
    )
    signed.measure.prepare(args, sdk, manifest)
    plan = sha(CONTROLS / "plan.json")
    fresh(STATE)
    fresh(STATE / "tmp")
    fresh(RESULT)
    try:
        job = capture(
            EV,
            "guest",
            [
                "/bin/bash",
                "-p",
                TESTS / "guest.sh",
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
        after = release.package.inspect(sdk, manifest, EV / "sdk.lock.json")
        write_once(EV / "after.json", canonical(after))
        require(
            after == before
            and sha(CONTROLS / "plan.json") == plan
            and tree(CONTROLS) == read(EV / "controls.json"),
            "installation or measurement policy changed",
        )
    require(job["exit"] == 0, "guest did not complete its entire suite")
    write(
        EV / "exercise.json",
        {
            "format": "proven.developer.fault-exercise.v1",
            "requestSha256": sha(EV / "request.json"),
            "planSha256": plan,
            "worker": read(EV / "worker.json"),
            "guest": job,
            "observationSha256": sha(RESULT / "observation.json"),
        },
    )


def audit_argv(evidence, state, suite):
    require(suite in control.SUITES, "unexpected guest suite")
    controls = evidence / "controls"
    return [
        "/usr/bin/python3",
        "-IBS",
        TESTS / "audit.py",
        evidence / "sdk.lock.json",
        controls,
        state,
        evidence / "result",
        suite,
        sha(controls / "plan.json"),
    ]


def audited(evidence, doc):
    record = read(evidence / "exercise.json")
    require(
        record["format"] == "proven.developer.fault-exercise.v1"
        and record["observationSha256"] == sha(evidence / "result/observation.json")
        and record["requestSha256"] == sha(evidence / "request.json")
        and record["worker"] == read(evidence / "worker.json")
        and record["planSha256"] == sha(evidence / "controls/plan.json")
        and record["guest"] == read(evidence / "guest/process.json")
        and record["guest"]["exit"] == 0
        and tree(evidence / "controls") == read(evidence / "controls.json")
        and (evidence / "after.json").read_bytes()
        == (evidence / "before.json").read_bytes()
        and sha(evidence / "sdk.lock.json") == doc["sdk"]["sdkLockSha256"]
        and sha(evidence / "manifest.json") == doc["sdk"]["release"]["manifestSha256"]
        and (evidence / "request.json").read_bytes() == control.public(doc),
        "different measurements, release or job",
    )


MATRIX = {
    "dev": (
        14,
        2,
        ["negative-generate", "negative-build", "negative-publish-checked-program"],
    ),
    "strict": (
        22,
        4,
        [
            "diagnostic-loss-generate",
            "diagnostic-loss-check",
            "negative-generate",
            "negative-build",
            "negative-publish-checked-program",
        ],
    ),
    "background": (
        56,
        8,
        [
            "cancel-loss",
            "use-loss",
            "display-loss",
            "submit-loss",
            "worker-loss-generate",
            "worker-loss-check",
            "worker-loss-build",
            "worker-loss-publish-checked-program",
        ],
    ),
}
STAGES = {
    "dev": {"authorize": 22, "display": 0, "prove": 9},
    "background": {"authorize": 54, "display": 20, "prove": 16},
    "strict": {"authorize": 33, "display": 0, "prove": 7},
}


def matrix(review, suite, sdk):
    """Keep the caller's independent roster separate from the guest exercise."""
    count, mounts, losses = MATRIX[suite]
    require(
        review["format"] == "proven.decision.development.replay.v1"
        and review["status"] == "OBSERVED"
        and review["releaseCredit"] is False
        and review["suite"] == suite
        and review["release"]["source"]["revision"] == sdk["identity"]["revision"]
        and review["release"]["cliSha256"] == sdk["cliSha256"]
        and review["release"]["sdkLockSha256"] == sdk["sdkLockSha256"]
        and review["cases"] == count
        and review["mountRefusals"] == mounts
        and review["lost"] == losses
        and review["consumed"] > 0
        and review["stages"] == STAGES[suite]
        and sum(review["stages"].values()) == review["consumed"] + len(losses),
        "unrelated or incomplete checker fault observations",
    )


def main(action):
    doc = control.current()
    worker = {**hosted(), "suite": os.environ["SUITE"]}
    if action == "fetch":
        write(EV / "worker.json", worker)
        shutil.copyfile(control.REPO / control.POLICY, EV / "request.json")
        return release.fetch(doc, BASE, EV)
    signed.inputs(doc, worker)
    if action == "exercise":
        return exercise(doc, worker)
    require(action == "audit", "unknown action")
    audited(EV, doc)
    capture(EV, "audit", audit_argv(EV, STATE, worker["suite"]))
    matrix(read(EV / "audit/stdout"), worker["suite"], doc["sdk"])
    print("Developer fault observation", sha(EV / "audit/stdout"))


if __name__ == "__main__":
    os.umask(0o077)
    main(sys.argv[1])
