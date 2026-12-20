"""T13 host preparation, separate from the measured application and clock.

Load the authenticated compiler and check only the SDK's immutable Hello
starter. Do not copy any application or compiler outputs to the trial.
The preparation receipt grants no proof or test credit.
"""

import json
import re
import secrets
import time

from toolchain import artifacts
from toolchain.trials.channel import (
    canonical,
    decode,
    digest,
    identity,
    require,
    unique,
    write_once,
)
from toolchain.trials.files import fingerprint, snapshot

NAME = "warmup"
COMMAND = ["check", "--json"]
LINKS = (
    "development.json",
    "dev/0/attempt.json",
    "dev/0/events.jsonl",
    "dev/0/launch.command.json",
    "dev/0/launch.metrics.json",
    "dev/0/launch.exit",
    "dev/0/launch.log",
    "dev/0/spawns.json",
    "dev/0/stdout",
)


def subject(config):
    require(
        config["sdk"]["signed"] is True
        and (
            (config["task"] == "T13" and config["profile"] == "t13")
            or (
                config["task"] == config["arm"] == "calibration"
                and config["profile"] == "starter"
                and config["warmup"] is True
            )
        ),
        "unauthorized warmup",
    )
    return {
        "profile": "starter",
        "project": NAME,
        "arm": "calibration",
        "task": "calibration",
        "start": "supplied",
        "commandSeconds": 1200,
        "sdk": config["sdk"],
        "trial": config["trial"],
        "source": config["source"],
    }


def evidence(folder, *, validation):
    def read(key):
        return decode((folder / key).read_bytes())

    summary = read("development.json")
    require(
        summary["status"] == "PASSED"
        and summary["phase"] == "trial"
        and summary["only"] is None
        and summary["diagnostics"] == [],
        "failed or filtered preparation",
    )
    ids = set()
    files = {"development.json": artifacts.digest(folder / "development.json")}
    runs = [("attempts", "//app:hello.dev")]
    if validation or "validationAttempts" in summary:
        runs.append(("validationAttempts", "//app:hello.tests.dev"))
    for index, (field, target) in enumerate(runs):
        prefix = f"dev/{index}/"
        attempt = read(prefix + "attempt.json")
        metrics = read(prefix + "launch.metrics.json")
        args = read(prefix + "launch.command.json")["argv"]
        uid = attempt["invocationId"]
        require(
            summary.get(field) == [attempt]
            and attempt["only"] is None
            and attempt["diagnostics"] == []
            and attempt["timeout"] is metrics["timeout"] is False
            and attempt["exitCode"] == metrics["exitCode"] == 0
            and metrics["elapsedSeconds"] > 0
            and (folder / prefix / "launch.exit").read_bytes() == b"0\n"
            and metrics["logSha256"] == artifacts.digest(folder / prefix / "launch.log")
            and attempt["logRef"] == prefix + "launch.log"
            and bool(uid)
            and uid not in ids
            and args[-1] == target
            and "--invocation_id=" + uid in args,
            "incomplete toolchain preparation",
        )
        ids.add(uid)
        for link in LINKS[1:]:
            path = prefix + link.removeprefix("dev/0/")
            files[path] = artifacts.digest(folder / path)
    return files


def result_call(data):
    response = data["answer"]
    doc = decode(response["stdout"].encode())
    run = data["runId"]
    require(
        data["layer"] == "sdk"
        and response["code"] == doc["exit"] == 0
        and doc["command"] == "check"
        and doc["complete"] is False
        and doc["diagnostics"] == []
        and doc["runId"] == run
        and re.fullmatch("p-[0-9a-f]{32}", run)
        and doc["projectId"] == "hello",
        "SDK starter failed to warm",
    )
    return run


def prepare(config, sdk, base, dispatch):
    cfg = subject(config)
    root = base / "preparation"
    out = base / "evidence/warmup"
    controls, state = root / "controls", root / "state"
    root.mkdir(mode=0o700)
    out.mkdir(mode=0o700)
    controls.mkdir(mode=0o700)
    for name in (
        ".",
        "operator",
        "operator/versions",
        "operator/issued",
        "guest",
        "guest/home",
        "guest/cache",
        "tmp",
    ):
        (state / name).mkdir(mode=0o700)
    (state / "tmp").chmod(0o1777)
    write_once(controls / "config.json", canonical(cfg))
    initial = snapshot(sdk / "share/templates/hello")
    packet = {
        "id": secrets.token_hex(16),
        "cwd": "/work/" + NAME,
        "request": {"argv": COMMAND},
    }
    start = time.time_ns()
    result = dispatch(cfg, sdk, 1, packet, initial, preparation=(out, controls, state))
    run = result_call(result)
    folder = state / "guest" / NAME / "out" / run / "check/link"
    observed = evidence(folder, validation=True)
    for name in observed:
        write_once(out / "link" / name, (folder / name).read_bytes())
    require(
        initial == snapshot(sdk / "share/templates/hello")
        and evidence(out / "link", validation=True) == observed
        and not (base / "state/operator/active.json").exists()
        and not (base / "evidence/started.json").exists(),
        "changed or late preparation",
    )
    write_once(
        out / "receipt.json",
        canonical(
            {
                "format": "proven.warmup.v1",
                "start": start,
                "end": time.time_ns(),
                "assignment": identity(config),
                "toolchain": identity(cfg),
                "starter": identity(fingerprint(initial)),
                "runId": run,
                "records": observed,
                "sharedOutputs": [],
            }
        ),
    )


def verify(config, root, ready, command):
    cfg = subject(config)
    out = root / "evidence/warmup"
    call = out / "calls/1"
    files = decode((call / "message.json").read_bytes())
    action = files["call"]
    response = decode((call / "result.json").read_bytes())
    receipt = decode((out / "receipt.json").read_bytes())
    # This is the independently authenticated local SDK manifest. It is
    # never sent over the bounded model/worker exchange.
    manifest = root / "evidence/sdk.lock.json"
    require(0 < manifest.stat().st_size <= 32 << 20, "SDK manifest size")
    raw = manifest.read_bytes()
    require(digest(raw) == config["sdk"]["sdkLockSha256"], "changed SDK manifest")
    lock = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    prefix = "share/templates/hello/"
    starter = {
        k[len(prefix) :]: v["sha256"]
        for k, v in lock["entries"].items()
        if k.startswith(prefix) and v["kind"] == "file"
    }
    require(
        0 < receipt["start"] <= receipt["end"] <= ready
        and receipt
        == {
            "format": "proven.warmup.v1",
            "start": receipt["start"],
            "end": receipt["end"],
            "assignment": identity(config),
            "toolchain": identity(cfg),
            "starter": identity(starter),
            "runId": result_call(response),
            "records": evidence(out / "link", validation=config["profile"] == "t13"),
            "sharedOutputs": [],
        }
        and files["configSha256"] == identity(cfg)
        and fingerprint(files["files"]) == starter
        and action["cwd"] == "/work/" + NAME
        and action["request"] == {"argv": COMMAND}
        and response["source"] == identity(starter)
        and decode((call / "cost.json").read_bytes())["returncode"] == 0
        and {p.name for p in (out / "calls").iterdir()} == {"1"},
        "unverified or late SDK preparation",
    )
    command(cfg, call, action["request"], response["answer"])
    return receipt
