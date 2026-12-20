"""T13 and signed study host preparation, outside the application clock.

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
MARKER = "toolchain/trials/preparation.json"
POLICY = "d582f365aaee402c544cc53f4b736e9445ab5b7e3f0271fd144d120a5ec5097e"
HISTORICAL = {f"sdk-v0.1.{i - 1}-r{i}" for i in range(1, 5)}
TARGETS = ["//app:hello.dev", "//app:hello.tests.dev"]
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


def policy():
    return {"warmup": True, "preparationSha256": POLICY}


def controller(repo):
    marker = repo / MARKER
    require(
        marker.resolve(strict=True) == marker and artifacts.digest(marker) == POLICY,
        "untrusted preparation controller",
    )
    return POLICY


def enabled(config, marker):
    """Derive the requirement from the tracked controller, never a request flag."""
    task, profile, arm = config["task"], config["profile"], config["arm"]
    signed = config["sdk"].get("signed") is True
    flags = set(config).intersection(policy())
    if marker is not None:
        require(marker == POLICY, "unknown preparation policy")
    if task == "T13":
        require(
            signed
            and arm == "T13"
            and not flags
            and profile in ("t13", "t13-freeze", "t13-replay"),
            "unexpected extension preparation",
        )
        return profile == "t13"
    calibration = task == arm == "calibration" and profile == "starter"
    if not signed:
        require(calibration and not flags, "unverified preparation release")
        return False
    if marker is None:
        require(
            config["sdk"].get("release", {}).get("tag") in HISTORICAL
            and (
                not flags
                or (calibration and flags == {"warmup"} and config["warmup"] is True)
            ),
            "missing signed study preparation policy",
        )
        return bool(flags)
    require(
        config.get("warmup") is True and config.get("preparationSha256") == POLICY,
        "signed study requires the exact preparation",
    )
    if not calibration:
        require(
            (
                task == arm == "G7"
                or (re.fullmatch(r"AI(?:0[1-9]|10)", task) and arm in ("A", "B", "C"))
            )
            and profile == ("starter" if task in ("AI03", "AI07") else "operator")
            and (
                config.get("format") == "proven.study.cell.v1"
                or (
                    config.get("format") == "proven.operator.exercise.v1"
                    and config.get("exercise") == "starter"
                    and profile == "operator"
                )
            ),
            "unrecognized preparation subject",
        )
    return True


def empty_workspace(base):
    """Measure the application workspace separately, before and after preparation."""
    guest = base / "state/guest"
    require(
        {p.name for p in guest.iterdir()} == {"cache", "home"},
        "application already present before ready",
    )
    for path in (guest / "cache", guest / "home", base / "state/tmp"):
        require(
            path == path.resolve(strict=True)
            and path.is_dir()
            and not any(path.iterdir()),
            "application cache or temporary directory is not empty",
        )


def header(config, starter):
    if "preparationSha256" not in config:
        return {"format": "proven.warmup.v1"}
    require(
        starter == config["sdk"]["release"]["starterSha256"],
        "unrelated signed Hello template",
    )
    return {
        "format": "proven.warmup.v2",
        "preparationSha256": POLICY,
        "targets": TARGETS,
        "userCacheBefore": "empty",
        "userCacheAfter": "empty",
    }


def subject(config):
    require(
        enabled(config, config.get("preparationSha256")),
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
    runs = [("attempts", TARGETS[0])]
    if validation or "validationAttempts" in summary:
        runs.append(("validationAttempts", TARGETS[1]))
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


def check_preparation(out, result, bound):
    """Reconcile the v2 response with both compiler calls before opening a session."""
    doc = decode(result["answer"]["stdout"].encode())
    link = out / "link"
    summary = decode((link / "development.json").read_bytes())
    observed = decode((out / "calls/1/client.metrics.json").read_bytes())
    cost = decode((out / "calls/1/cost.json").read_bytes())
    require(
        doc["result"] == "CHECKED"
        and doc["freshness"] == "CURRENT"
        and all(doc[key] is None for key in ("proof", "elf", "sha256", "decision"))
        and type(doc["exit"]) is type(result["answer"]["code"]) is int
        and canonical(doc["data"]["development"]) == canonical(summary)
        and type(summary["recovered"]) is int
        and summary["recovered"] == 0,
        "inconsistent signed starter response",
    )
    require(
        observed["timeout"] is False
        and type(observed["exit"]) is int and observed["exit"] == 0
        and type(observed["elapsedNs"]) is type(doc["elapsedMs"]) is int
        and type(cost["elapsedNs"]) is int
        and observed["elapsedNs"] <= cost["elapsedNs"]
        and 0 < doc["elapsedMs"] * 1_000_000 <= observed["elapsedNs"] <= bound * 10**9,
        "starter exceeded its command window",
    )
    elapsed = 0
    for i, stage in enumerate(("attempts", "validationAttempts")):
        prefix = f"dev/{i}/"
        attempt = summary[stage][0]
        metrics = decode((link / prefix / "launch.metrics.json").read_bytes())
        require(
            attempt["truncated"] is False
            and type(attempt["emitted"]) is type(attempt["reported"]) is int
            and attempt["reported"] == attempt["emitted"] == 0
            and type(attempt["exitCode"]) is type(metrics["exitCode"]) is int
            and attempt["stdoutRef"] == prefix + "stdout"
            and metrics["stdoutSha256"] == artifacts.digest(link / prefix / "stdout")
            and type(metrics["elapsedSeconds"]) in (int, float)
            and 0 < metrics["elapsedSeconds"] <= bound,
            "inconsistent starter compiler attempt",
        )
        elapsed += metrics["elapsedSeconds"]
    # The CLI floors elapsed milliseconds. Both sequential compiler calls
    # must fit inside the CLI clock, even when the operator waited longer.
    require(
        elapsed * 10**9 <= observed["elapsedNs"]
        and elapsed * 1000 < doc["elapsedMs"] + 1,
        "inconsistent preparation clocks",
    )


def prepare(config, sdk, base, dispatch):
    cfg = subject(config)
    if "preparationSha256" in config:
        empty_workspace(base)
        require(
            not (base / "evidence/started.json").exists()
            and not (base / "state/operator/active.json").exists(),
            "application clock already running",
        )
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
    descriptor = header(config, identity(fingerprint(initial)))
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
    if "preparationSha256" in config:
        check_preparation(out, result, cfg["commandSeconds"])
        empty_workspace(base)
    write_once(
        out / "receipt.json",
        canonical(
            {
                **descriptor,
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
    descriptor = header(config, identity(starter))
    require(
        set(files) == {"configSha256", "files", "call"}
        and set(action) == {"id", "cwd", "request"}
        and re.fullmatch("[0-9a-f]{32}", action["id"]),
        "unrecognized preparation call",
    )
    require(
        type(receipt["start"]) is type(receipt["end"]) is type(ready) is int
        and 0 < receipt["start"] <= receipt["end"] <= ready
        and receipt
        == {
            **descriptor,
            "start": receipt["start"],
            "end": receipt["end"],
            "assignment": identity(config),
            "toolchain": identity(cfg),
            "starter": identity(starter),
            "runId": result_call(response),
            "records": evidence(
                out / "link",
                validation=config["profile"] == "t13" or "preparationSha256" in config,
            ),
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
    if "preparationSha256" in config:
        check_preparation(out, response, cfg["commandSeconds"])
    return receipt
