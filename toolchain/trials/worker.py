"""Hosted CI transport and custody. Test processes have no access to this worker."""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
import package
from common import sha

from toolchain import artifacts
from toolchain.trials import enrollment, warm
from toolchain.trials.channel import (
    PIN,
    TRIAL,
    Channel,
    Refusal,
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.files import APPLICATION, valid
from toolchain.trials.limits import Meter, instruction

BASE = REPO / "out/study"
EVIDENCE = BASE / "evidence"
STATE = BASE / "state"
CONTROLS = BASE / "controls"
POLICY = "policy/assessments.json"
GUEST = (
    "channel.py",
    "files.py",
    "limits.py",
    "execute.py",
    "endpoint.py",
    "predecessor.py",
)
ROOTS = ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_ARCH")
NAMES = ("sdkLockSha256", "cliSha256", "compilerSha256", "operatorSha256")


def save(name, value):
    write_once(EVIDENCE / name, canonical(value))


def git(*args):
    return subprocess.check_output(["git", "-C", REPO, *args]).decode().strip()


def assignment():
    require(
        os.environ["GITHUB_REPOSITORY"] == "hculap/Proven"
        and os.environ["GITHUB_REF"] == "refs/heads/ci/proven-studies"
        and os.environ["GITHUB_EVENT_NAME"] == "push"
        and os.environ["GITHUB_ACTOR"] == "hculap"
        and os.environ["GITHUB_TRIGGERING_ACTOR"] == "hculap"
        and os.environ["RUNNER_ENVIRONMENT"] == "github-hosted"
        and os.environ["RUNNER_ARCH"] == "X64"
        and os.environ["GITHUB_SHA"] == git("rev-parse", "HEAD")
        and os.environ["GITHUB_RUN_ATTEMPT"] == "1",
        "foreign/retried submission",
    )
    ticket = decode((REPO / POLICY).read_bytes())
    trial = os.environ["TRIAL"]
    require(
        TRIAL.fullmatch(trial)
        and ticket["format"] == "proven.trials.v1"
        and trial in ticket["trials"]
        and ticket["source"] in git("show", "-s", "--format=%P", "HEAD").split()
        and git("diff", "--name-status", ticket["source"], "HEAD") == "A\t" + POLICY
        and not git("status", "--porcelain", "--untracked-files=no"),
        "unreviewed execution inputs",
    )
    enrollment.verify(os.environ["GITHUB_SHA"], ticket)
    config = ticket["trials"][trial]
    require(
        config["trial"] == trial
        and config["source"] == ticket["source"]
        and APPLICATION.fullmatch(config["project"])
        and config["start"] in ("empty", "supplied")
        and config["profile"]
        in ("starter", "operator", "t13", "t13-freeze", "t13-replay")
        and config["profile"].startswith("t13") == (config["task"] == "T13")
        and config["arm"] in ("A", "B", "C", "T13", "G7", "calibration")
        and (config["arm"] == "calibration") == (config["task"] == "calibration")
        and 0 < config["commandSeconds"] <= 5400
        and all(PIN.fullmatch(config["sdk"][key]) for key in NAMES),
        "assignment mismatch",
    )
    require(git("ls-files", "--", warm.MARKER) == warm.MARKER, "untracked preparation")
    warm.enabled(config, warm.controller(REPO))
    return config


def fetch(config):
    sdk = config["sdk"]
    if sdk.get("signed") is True:
        from toolchain.trials import release_import

        return release_import.fetch(config, BASE, EVIDENCE)
    require(
        config["task"] == "calibration",
        "a measured session requires an authenticated release",
    )
    pub = sdk["identity"]
    number = pub["run"]
    job = artifacts.api(f"runs/{number}")
    jobs = artifacts.api(f"runs/{number}/attempts/{pub['attempt']}/jobs?per_page=100")[
        "jobs"
    ]
    builds = [j for j in jobs if j["name"] == "distribution"]
    require(
        job["head_sha"] == pub["revision"]
        and job["head_branch"] == "feat/proven-native"
        and job["run_attempt"] == pub["attempt"]
        and job["event"] == "push"
        and job["actor"]["login"] == "hculap"
        and job["triggering_actor"]["login"] == "hculap"
        and job["head_repository"]["full_name"]
        == job["repository"]["full_name"]
        == artifacts.REPO
        == "hculap/Proven"
        and job["path"] == ".github/workflows/distribution.yml"
        and len(builds) == 1
        and builds[0]["status"] == "completed"
        and builds[0]["conclusion"] == "success"
        and builds[0]["head_sha"] == pub["revision"],
        "unauthenticated SDK build",
    )
    item = artifacts.lookup(number, f"unsigned-sdk-{pub['attempt']}")
    require(sdk["artifact"] == item, "SDK substitution")
    artifacts.download(item, BASE / "download")
    require(artifacts.lookup(number, item["name"]) == item, "transfer source changed")
    receipt = BASE / "download/result.json"
    raw = receipt.read_bytes()
    record = decode(raw)
    require(
        digest(raw) == sdk["receiptSha256"]
        and all(record[k] == sdk[k] for k in (*NAMES, "identity"))
        and record["status"] == "ASSEMBLED"
        and record["signed"] is False,
        "SDK receipt",
    )
    save(
        "source.json",
        {
            "artifact": item,
            "run": number,
            "builder": builds[0]["id"],
            "sdk": sdk,
            "assignment": config,
            "controller": os.environ["GITHUB_SHA"],
            "job": "gh-" + os.environ["GITHUB_RUN_ID"] + "-1",
        },
    )
    print(
        "Pinned",
        pub["runId"],
        "artifact",
        item["id"],
        "on",
        config["trial"],
        flush=True,
    )


def control(config):
    for directory in (
        STATE,
        STATE / "guest",
        STATE / "guest/home",
        STATE / "guest/cache",
        STATE / "operator",
        STATE / "operator/versions",
        STATE / "operator/issued",
        STATE / "tmp",
        CONTROLS,
        BASE / "readonly",
    ):
        directory.mkdir(mode=0o700)
    (STATE / "tmp").chmod(0o1777)
    for name in GUEST:
        write_once(
            BASE / "readonly/toolchain/trials" / name, (HERE / name).read_bytes()
        )
    if config["profile"] == "operator":
        # Packages reside outside the model view. Their paths and all bytes
        # are part of the controller snapshot, including executable review.
        source = REPO / config["approvalPath"]
        require(
            source.resolve(strict=True) == source
            and source.is_relative_to(REPO / "docs"),
            "operator document path",
        )
        for area in ("scope", "review"):
            shutil.copytree(source / area, CONTROLS / area)
            require(
                sha(CONTROLS / area / (area + ".json")) == config[area + "Sha256"],
                "different review package",
            )
    if config["profile"].startswith("t13"):
        from toolchain.trials.endpoint import provision

        provision(config, BASE, STATE)
    write_once(CONTROLS / "config.json", canonical(config))


def install(config):
    if config["sdk"].get("signed") is True:
        from toolchain.trials import release_import

        installed = release_import.install(config, BASE, EVIDENCE)
        control(config)
        return installed
    require(config["task"] == "calibration", "disallowed preflight SDK")
    args = argparse.Namespace(
        policy=None,
        roots=None,
        out=EVIDENCE,
        work=BASE,
        receipt=BASE / "download/result.json",
        assets=BASE / "download/assets",
        receipt_sha256=config["sdk"]["receiptSha256"],
    )
    root, release = package.install(args)
    before = package.inspect(root, release, EVIDENCE / "sdk.lock.json")
    require(
        all(before[key] == config["sdk"][key] for key in NAMES[:3])
        and sha(root / "bin/proven-prepare") == config["sdk"]["operatorSha256"],
        "changed SDK installation",
    )
    save("before.json", before)
    control(config)
    return root, release, before


def dispatch(config, sdk, n, packet, files, *, preparation=None):
    evidence, controls, state = EVIDENCE, CONTROLS, STATE
    if preparation is not None:
        require(config["task"] == "calibration", "untrusted preparation call")
        evidence, controls, state = preparation
    path = evidence / "calls" / str(n)
    path.mkdir(parents=True)
    message = {"configSha256": identity(config), "call": packet, "files": files}
    write_once(path / "message.json", public(message))
    env = {name: os.environ[name] for name in ROOTS}
    env["PATH"] = "/usr/bin:/usr/sbin:/bin:/sbin"
    cmd = [HERE / "guest.sh", sdk, controls, state, path, BASE / "readonly"]
    started = time.monotonic_ns()
    with (path / "controller.log").open("xb") as log:
        proc = subprocess.Popen(
            cmd,
            cwd=BASE,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            code = proc.wait(timeout=config["commandSeconds"] + 300)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=15)
    duration = time.monotonic_ns() - started
    write_once(
        path / "cost.json",
        canonical(
            {
                "elapsedNs": duration,
                "returncode": code,
                "diskFree": shutil.disk_usage(BASE).free,
            }
        ),
    )
    if code:
        print((path / "controller.log").read_text()[-800:], flush=True)
        if (path / "failure.log").exists():
            print((path / "failure.log").read_text()[-900:], flush=True)
        raise RuntimeError("guest operation stopped")
    result = decode((path / "result.json").read_bytes())
    require(
        result["layer"] in ("operator", "static-review", "sdk")
        and result["answer"]["code"] in (0, 2, 3, 4, 5, 6),
        "bad guest result",
    )
    return result


def exchange(config, sdk):
    trial = config["trial"]
    link = Channel(BASE / "wire", trial, identity(config), True)
    packet = link.receive(time.monotonic() + 900)
    require(packet == {"open": identity(config)}, "missing reviewed session")
    opened = time.time_ns()
    link.send(
        {"ready": identity(config), "time": opened, "job": os.environ["GITHUB_RUN_ID"]}
    )
    print("Ready", trial, identity(config), flush=True)
    meter = None
    stop = time.monotonic() + 1800
    while True:
        packet = link.receive(stop, interval=4)
        if meter is None:
            require(
                set(packet) == {"start", "deadline"}
                and opened <= packet["start"] <= time.time_ns() + 10**9
                and packet["deadline"] - packet["start"]
                == config["budget"]["activeSeconds"] * 10**9,
                "trial clock",
            )
            meter = Meter(config["task"], config["budget"])
            end_ns = packet["deadline"]
            stop = (
                min(
                    meter.deadline,
                    time.monotonic() + (packet["deadline"] - time.time_ns()) / 10**9,
                )
                + 60
            )
            save("started.json", packet)
            write_once(
                STATE / "operator/active.json", canonical({"trial": trial, **packet})
            )
            link.send({"running": trial})
            continue
        if set(packet) == {"finish", "files", "record"}:
            valid(packet["files"])
            require(
                PIN.fullmatch(packet["record"])
                and packet["finish"]
                in ("submitted", "interrupted", "timeout", "infrastructure"),
                "invalid completion",
            )
            save("submission.json", packet)
            link.send(
                {
                    "recorded": identity(packet),
                    "attempted": meter.calls,
                    "iterations": meter.iterations,
                }
            )
            print(
                "Recorded", meter.calls, meter.iterations, packet["finish"], flush=True
            )
            return
        require(time.time_ns() <= end_ns, "no command after active time")
        if "refusal" in packet:
            row = meter.refusal(packet)
            save(
                "counts/" + str(meter.calls) + ".json",
                row | {"refusal": packet["refusal"]},
            )
            link.send({"denied": identity(packet)})
            continue
        require(set(packet) == {"call", "files", "meter"}, "unknown request type")
        row = meter.consume(packet["call"])
        require(
            all(
                row[k] == packet["meter"][k]
                for k in ("ordinal", "operation", "iterations", "request")
            ),
            "different budget or command",
        )
        save("counts/" + str(meter.calls) + ".json", row)
        try:
            instruction(packet["call"], packet["files"], config)
        except Refusal as error:
            result = {
                "layer": "operator",
                "answer": {"code": 3, "stdout": "", "stderr": str(error) + "\n"},
            }
        else:
            result = dispatch(config, sdk, meter.calls, packet["call"], packet["files"])
        link.send({"observation": identity(packet), "response": result})
        print(
            meter.calls,
            row["operation"],
            result["layer"],
            result["answer"]["code"],
            flush=True,
        )


def run(config):
    require(
        decode((EVIDENCE / "source.json").read_bytes())["assignment"] == config,
        "other assignment",
    )
    sdk, release, before = install(config)
    try:
        if warm.enabled(config, warm.controller(REPO)):
            warm.prepare(config, sdk, BASE, dispatch)
        if config["profile"] == "t13-freeze":
            from toolchain.trials.endpoint import freeze

            freeze(config, BASE, sdk, STATE)
        else:
            exchange(config, sdk)
    finally:
        after = package.inspect(sdk, release, EVIDENCE / "sdk.lock.json")
        save("after.json", after)
        require(before == after, "trial changed the SDK")
        if (BASE / "wire").is_dir():
            for path in (BASE / "wire").glob("*.*"):
                if path.is_file():
                    write_once(EVIDENCE / "frames" / path.name, path.read_bytes())


if __name__ == "__main__":
    os.umask(0o077)
    try:
        args = sys.argv[1:]
        require(args in (["fetch"], ["run"]), "expected fetch or run")
        (fetch if args[0] == "fetch" else run)(assignment())
    except Exception:
        if EVIDENCE.is_dir():
            write_once(EVIDENCE / "error.log", traceback.format_exc().encode())
        raise
