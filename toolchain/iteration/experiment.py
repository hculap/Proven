"""Collect isolated compiler cost observations only. Never issue an application result."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from common import capture, fresh, hosted, read, require, sha, tree, write

from toolchain.trials import release_import as release
from toolchain.trials.channel import identity

ROOT = REPO / "out/iteration"
EVIDENCE = ROOT / "evidence"
PREDECESSOR = REPO / "docs/evidence/sdk-r9/descriptor.json"
PIN = "6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3"
SOURCE = "eb28db19e760a4a5729c2cd87b154959b521aa1c"
FILES = (".bazelrc", ".bazelversion", "MODULE.bazel", "MODULE.bazel.lock")
FIXTURE = REPO / "toolchain/cli/hello-control.json"
WORKER = HERE.parent / "worker"
STUDY = os.environ.get("GITHUB_JOB") == "phases"
MARKER = WORKER / "study.txt" if STUDY else HERE / "cost.txt"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=REPO)


def assignment():
    meta, sdk = hosted(), read(PREDECESSOR)
    env = os.environ
    require(
        meta["controller"] == git("rev-parse", "HEAD").decode().strip()
        and meta["job"] in ("cost", "phases")
        and env["GITHUB_REPOSITORY"] == "hculap/Proven"
        and env["GITHUB_REPOSITORY_ID"] == "1503483368"
        and env["GITHUB_REF"] == "refs/heads/feat/proven-native"
        and env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == "hculap"
        and env["GITHUB_EVENT_NAME"] == "push"
        and env["GITHUB_RUN_ATTEMPT"] == "1"
        and not git("status", "--porcelain")
        and not git("diff", "--name-only", SOURCE, "HEAD", "--", *FILES, str(FIXTURE))
        and identity(sdk) == sha(PREDECESSOR) == PIN
        and sdk["identity"]["revision"] == SOURCE
        and sdk["release"]["tag"] == "sdk-v0.1.8-r9"
        and sdk["fixtureSha256"] == sha(FIXTURE),
        "wrong source, runner or release",
    )
    return {
        "format": "proven.compiler.observations.v1",
        "controller": meta["controller"],
        "run": meta["runId"],
        "experiment": MARKER.read_text().strip(),
        "sdk": sdk,
        "releaseCredit": False,
    }


def main(action):
    os.umask(0o077)
    doc = assignment()
    if action == "fetch":
        fresh(ROOT)
        fresh(EVIDENCE)
        write(EVIDENCE / "request.json", doc)
        write(EVIDENCE / "runner.json", hosted())
        return release.fetch(doc, ROOT, EVIDENCE)
    require(
        action == "run"
        and not any(k in os.environ for k in ("GH_TOKEN", "GITHUB_TOKEN"))
        and doc == read(EVIDENCE / "request.json"),
        "incorrect scope",
    )
    sdk, manifest, before = release.install(doc, ROOT, EVIDENCE)
    inputs = fresh(EVIDENCE / "control")
    for p in FILES:
        shutil.copyfile(REPO / p, inputs / p)
    shutil.copyfile(FIXTURE, inputs / "edit.json")
    shutil.copyfile(MARKER, inputs / "experiment.txt")
    if not STUDY and doc["experiment"] == "09":
        shutil.copyfile(HERE / "relay.sh", inputs / "relay.sh")
    if not STUDY and doc["experiment"] == "origin-01":
        from toolchain.worker.ticket import acquire
        acquire.stage(acquire.ROOT, inputs, EVIDENCE, relay=HERE / "relay.sh", projected=True)
    if not STUDY and doc["experiment"] == "admission-origin-01":
        from toolchain.iteration import admission_sources
        from toolchain.worker.ticket import acquire
        acquire.stage(acquire.ROOT, inputs, EVIDENCE, projected=True)
        admission_sources.stage(inputs, EVIDENCE)
    if STUDY:
        base = REPO / "out/build"
        driver = base / "profile-driver"
        require((base / "evidence/identity.sha256").read_text() == f"{sha(driver)}  {driver}\n",
                "wrong observer image")
        installed = shutil.copyfile(driver, inputs / "profile-driver")
        installed.chmod(0o555)
        require(sha(driver) == sha(installed), "observer copy drift")
    pin = write(inputs / "plan.json", {"inputs": tree(inputs), "request": identity(doc)})
    state = fresh(ROOT / "state")
    fresh(state / "tmp")
    raw = fresh(EVIDENCE / "result")
    try:
        process = capture(
            EVIDENCE,
            "guest",
            ["/bin/bash", "-p", HERE / "guest.sh", sdk, inputs, state, raw, "phases" if STUDY else "cost", pin],
            allow=(0, 1, 2, 3, 4, 5, 6),
            markers=True,
        )
    finally:
        after = release.package.inspect(sdk, manifest, EVIDENCE / "sdk.lock.json")
        write(EVIDENCE / "after.json", after)
        require(before == after and doc == assignment(), "changed source or SDK")
    for name in ("stdout", "stderr"):
        print((EVIDENCE / "guest" / name).read_bytes()[-2000:].decode(errors="replace"))
    print("Probe exit", process["exit"])
    require(process["exit"] == 0, "probe failed")


if __name__ == "__main__":
    main(sys.argv[1])
