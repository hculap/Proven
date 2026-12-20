"""Run one preassigned judgment on a dedicated worker. No SDK executable is staged."""

import os
import re
import subprocess
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[3]))
    __package__ = "toolchain.trials.written"

from toolchain.ci.admission import git
from toolchain.trials.channel import TRIAL, canonical, identity, write_once
from toolchain.trials.judge.records import digest, direct, require, tree
from toolchain.trials.judge.run import GENERAL, modules

from . import outputs, runtime
from .queue import BRANCH, ERRORS, HERE, POLICY, REPO, authenticate, source_check

BASE = REPO / "out/written"


def hosted():
    pins = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": "hculap/Proven",
        "GITHUB_ACTOR": "hculap",
        "GITHUB_TRIGGERING_ACTOR": "hculap",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF": "refs/heads/" + BRANCH,
        "GITHUB_RUN_ATTEMPT": "1",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
        "RUNNER_ARCH": "X64",
        "GITHUB_SHA": git("rev-parse", "HEAD").decode().strip(),
        "ImageOS": "ubuntu24",
    }
    require(
        all(os.environ[k] == v for k, v in pins.items())
        and os.uname().machine == "x86_64"
        and os.geteuid() != 0
        and sys.flags.isolated
        and sys.flags.no_site
        and sys.dont_write_bytecode
        and sys.version_info[:2] == (3, 12)
        and sys.executable == "/usr/bin/python3.12"
        and not git("status", "--porcelain", "--untracked-files=no"),
        "unexpected runner",
    )
    ticket, queue, lock = authenticate(pins["GITHUB_SHA"])
    source_check(ticket["source"])
    require((REPO / POLICY).read_bytes() == canonical(queue), "changed checkout")
    return ticket, queue, lock


def stage(area, cfg, files, lock):
    root = area / "root"
    (area / "result").mkdir(parents=True, mode=0o700)
    root.mkdir(mode=0o700)
    interpreter = runtime.measure(root)
    runtime.verify(interpreter)
    for name in ("tmp", "proc", "result", "dev"):
        (root / name).mkdir(mode=0o700)
    (root / "dev/null").touch()
    for path in (GENERAL, HERE.parent / "judge"):
        dest = root / "trusted" / path.relative_to(REPO)
        for src in path.glob("*.py"):
            if not src.name.startswith("test_"):
                write_once(dest / src.name, direct(src).read_bytes())
        key = "driverSha256" if path.name == "judge" else "evaluatorSha256"
        require(modules(dest, True) == cfg[key], "guest code substitution")
    write_once(root / "sdk/sdk.lock.json", lock)
    write_once(root / "operator/judge.json", canonical(cfg))
    for name, value in files.items():
        if name.startswith("evidence/"):
            write_once(root / "operator" / name, value.encode())
    require(
        tree(root / "operator")
        == {
            "judge.json": identity(cfg),
            **{
                k: digest(v.encode())
                for k, v in files.items()
                if k.startswith("evidence/")
            },
        }
        and tree(root / "sdk") == {"sdk.lock.json": cfg["sdkLockSha256"]},
        "changed evidence or lock",
    )
    return interpreter


def run(ticket, queue, lock):
    trial = os.environ["TRIAL"]
    require(TRIAL.fullmatch(trial), "unassigned trial")
    cfg = ticket["requests"][trial]
    run_id = int(os.environ["GITHUB_RUN_ID"])
    area = BASE / "private"
    files = queue["trials"][trial]["files"]
    rec = {
        **outputs.outcome(trial, ticket, run_id),
        "image": os.environ["ImageOS"],
        "imageVersion": os.environ["ImageVersion"],
        "runtime": None,
        "process": None,
        "phase": "stage",
        "failure": None,
        "status": "REFUSED",
        "observed": {},
        "files": None,
    }
    BASE.mkdir(parents=True, mode=0o700)
    failure_line = None
    try:
        rec["runtime"] = stage(area, cfg, files, lock)
        rec["phase"] = "runtime"
        inputs = tree(area / "root")
        python = rec["runtime"]["pythonSha256"]
        require(inputs[runtime.PYTHON] == python, "installed interpreter drift")
        rec["phase"] = "guest"
        start = time.monotonic_ns()
        process = subprocess.run(
            ["/bin/bash", "-p", HERE / "guest.sh", area, identity(cfg), trial, python],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            env={
                **{
                    k: os.environ[k]
                    for k in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_ARCH")
                },
                "PATH": "/usr/bin:/usr/sbin:/bin:/sbin",
                "LC_ALL": "C.UTF-8",
            },
        )
        rec["process"] = {
            "exit": process.returncode,
            "elapsedNs": time.monotonic_ns() - start,
            "stdoutSha256": digest(process.stdout),
            "stderrSha256": digest(process.stderr),
        }
        marker = re.search(rb"(?m)^guest-failure-line=([0-9]{1,3})$", process.stderr)
        if marker:
            failure_line = int(marker[1])
        rec["phase"] = "drift"
        folder = area / "result/judge"
        if folder.is_dir():
            rec["observed"] = {
                k: v for k, v in tree(folder).items() if k in outputs.LOGS
            }
        require(
            tree(area / "root") == inputs
            and rec["runtime"] == runtime.measure(None)
            and not git("status", "--porcelain", "--untracked-files=no")
            and set((area / "result").iterdir()) == {folder},
            "drift or missing result",
        )
        rec["phase"] = "output"
        logs = outputs.transcript(folder, cfg, files, process.returncode, python)
        ready = {
            **rec,
            "status": {0: "PASS", 5: "FAIL", 6: "UNAVAILABLE"}[process.returncode],
            "files": logs,
        }
        outputs.verify(ready, trial, ticket, run_id)
        rec = ready
    except ERRORS as error:
        # Keep the stage, process, hashes of all known outputs and failure type.
        # Never pass unfiltered error strings through Actions command processing.
        locations = []
        cursor = error.__traceback__
        while cursor:
            file = Path(cursor.tb_frame.f_code.co_filename)
            if file.parent == HERE:
                locations.append([file.name, cursor.tb_lineno])
            cursor = cursor.tb_next
        rec["failure"] = {
            "type": type(error).__name__,
            "controller": locations,
            "guestLine": failure_line,
        }
        outputs.verify(rec, trial, ticket, run_id)
    write_once(BASE / "worker.json", canonical(rec))
    print("sealed review", trial, rec["phase"], rec["status"], identity(rec))
    return 3 if rec["failure"] else rec["process"]["exit"]


def main():
    os.umask(0o077)
    ticket, queue, lock = hosted()
    if sys.argv[1:] == ["list"]:
        print("trials=" + canonical(sorted(ticket["requests"])).decode().strip())
        return 0
    require(sys.argv[1:] == ["run"], "wrong command")
    return run(ticket, queue, lock)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ERRORS as error:
        sys.exit("written controller refused (" + type(error).__name__ + ")")
