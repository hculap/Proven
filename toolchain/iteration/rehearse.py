"""Independent observation of a specific unsigned build. Never admission evidence."""

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
import package
from common import capture, checksum, fresh, hosted, read, require, sha, tree, write

from toolchain.iteration import controls
from toolchain.trials.channel import canonical, write_once

ROOT = REPO / "out/iteration"
EVIDENCE = ROOT / "evidence"
PREDECESSOR = 50879897637
RECEIPT = "f60290306af042ccc124c732dfcb4c9ab66a7bbf80ec02539faae0f1b853313e"
SOURCE = "a5bf7fa756cccee7e827ef1ac05725ed32321117"
FIXTURE = "a43d45132daeb613d4200ddec8c8fd454de668756e1f60fbb4c63b9a747f0035"
TIMING = REPO / "tests/sdk/iteration"
ADMISSION = HERE / "admission"
MODES = ("endpoint", "domain", "prove", "build", "background", "admission", "loopback")


def exercise():
    worker = hosted()
    suite = os.environ["SUITE"]
    require(
        worker["job"] == "observe"
        and suite in MODES
        and not {"GH_TOKEN", "GITHUB_TOKEN"} & os.environ.keys(),
        "wrong workflow or environment",
    )
    write(EVIDENCE / "worker.json", {**worker, "suite": suite})
    args = SimpleNamespace(
        assets=ROOT / "input/assets",
        receipt=ROOT / "input/result.json",
        receipt_sha256=RECEIPT,
        out=EVIDENCE,
        work=fresh(ROOT / "work"),
        policy=None,
        roots=None,
    )
    build = read(args.receipt, RECEIPT)
    require(
        build["identity"]["run"] == PREDECESSOR
        and build["identity"]["revision"] == SOURCE
        and build["signed"] is False
        and build["mode"] == "preflight"
        and sha(controls.FIXTURE) == FIXTURE,
        "different build or controls",
    )
    sdk, manifest = package.install(args)
    lock = EVIDENCE / "sdk.lock.json"
    before = package.inspect(sdk, manifest, lock)
    write_once(EVIDENCE / "before.json", canonical(before))
    manifest_pin = build["assets"]["manifest"]["sha256"]
    require(
        sha(EVIDENCE / "manifest.json") == manifest_pin
        and sha(lock) == build["sdkLockSha256"] == manifest["sdkLockSha256"]
        and manifest["source"]["revision"] == SOURCE,
        "unexpected manifest or lock",
    )
    if suite == "loopback":
        from toolchain.iteration.loopback import prepare

        try:
            return prepare.exercise(ROOT, sdk, build, manifest, worker["runId"], worker["controller"])
        finally:
            after = package.inspect(sdk, manifest, lock)
            write_once(EVIDENCE / "after.json", canonical(after))
            require(after == before, "installation changed during commissioning")
    admission = suite == "admission"
    resident = suite in ("endpoint", "domain")
    tools = ADMISSION if admission else TIMING
    audit = ["/usr/bin/python3", "-IBS", tools / "audit.py"]
    oracle = checksum(
        subprocess.check_output([*audit, "--oracle-sha256"], cwd=REPO).decode().strip()
    )
    inputs = {
        "source": SOURCE,
        "oracleSha256": oracle,
        "sdk": {
            "identity": build["identity"],
            "fixtureSha256": FIXTURE,
            "sdkLockSha256": sha(lock),
            "cliSha256": manifest["cliSha256"],
        },
    }
    write(
        EVIDENCE / "experiment.json",
        {**inputs, "releaseCredit": False, "signed": False},
    )
    plan = controls.prepare(EVIDENCE, sdk, inputs, worker["runId"], resident=resident)
    directory = EVIDENCE / "controls"
    raw = fresh(EVIDENCE / "result")
    state = fresh(ROOT / "state")
    fresh(state / "tmp")
    tail = (
        ["engineering", plan, EVIDENCE / "manifest.json", manifest_pin, sha(lock)]
        if admission
        else [suite, plan, *(["resident-watcher"] if resident else [])]
    )
    try:
        job = capture(
            EVIDENCE,
            "guest",
            ["/bin/bash", "-p", tools / "guest.sh", sdk, directory, state, raw, *tail],
            allow=(0, 5, 6),
            markers=True,
        )
    finally:
        after = package.inspect(sdk, manifest, lock)
        write_once(EVIDENCE / "after.json", canonical(after))
        require(
            after == before
            and sha(directory / "plan.json") == plan
            and tree(directory) == read(EVIDENCE / "controls.json"),
            "installation or measurement policy changed",
        )
    require(job["exit"] in (0, 5), "incomplete guest exercise")
    if resident:
        from toolchain.iteration.appliance.replay import inspect

        measured = inspect(
            EVIDENCE,
            suite,
            plan,
            manifest,
            package.locks(manifest, lock),
            sha(Path("/usr/bin/setpriv")),
        )
        write(EVIDENCE / "appliance.json", measured)
    mode = (
        ["--mode", "engineering", "--sdk-lock-sha256", sha(lock)]
        if admission
        else ["--suite", suite, *(["--resident-watcher"] if resident else [])]
    )
    report = capture(
        EVIDENCE,
        "audit",
        [
            *audit,
            "--state",
            state,
            "--out",
            raw,
            "--controls",
            directory,
            "--plan-sha256",
            plan,
            "--manifest",
            EVIDENCE / "manifest.json",
            "--manifest-sha256",
            manifest_pin,
            "--sdk-lock",
            lock,
            *mode,
        ],
        allow=(0, 5),
    )
    summary = read(EVIDENCE / "audit/stdout")
    require(
        summary["revision"] == SOURCE
        and summary["session"] == worker["runId"]
        and summary["planSha256"] == plan
        and summary["sdkLockSha256"] == sha(lock)
        and summary["manifestSha256"] == manifest_pin
        and job["exit"]
        == report["exit"]
        == {"OBSERVED": 0, "OVER_BUDGET": 5}[summary["status"]],
        "host and guest disagree",
    )
    print("Engineering observation", suite, summary["status"], flush=True)
    return report["exit"]


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(exercise())
