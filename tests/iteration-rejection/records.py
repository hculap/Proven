"""Read the pinned compiler's ordinary Bazel logs independently of the case result."""

import json
import re
from hashlib import sha256
from pathlib import Path

from claims import TARGET

from toolchain.actions import require, spawns
from toolchain.cli.prepare import read, relative, sha

GUEST = Path("/home/runner/work/Proven/Proven")
WORK = GUEST / "out/build"
VALIDATION = TARGET + ".tests"
RUNTIME = "//runtime:runtime"
PREFIX = "bazel-out/k8-fastbuild/bin/app/admission"
# Complete original argv lists from all three authenticated program spawn
# logs of run 50856660266. Hash the compact UTF-8 JSON array, in order.
COMMANDS = {
    (RUNTIME, "RattleContracts"): "6069d0bf1bc50c07772c4e7133478aca8cc6040c1e8f87224898fafe04871e9c",
    (RUNTIME, "RattleBodies"): "8c573efb38b426685ce5cf073b8a604f1fbbb47588dd73a8b83d8759102a4fe8",
    (RUNTIME, "RattleInterface"): "c1fb8942fc5b62f6eaeb296c9e9bd1d2e9116249cd6eee75f48eb1ae6ddd5757",
    (RUNTIME + ".tests", "RattleTheorem"): "6009f9b34aeaaa366a2f70781baad608733dabfec74073346cba3ea5a5c52f82",
    (RUNTIME, "RattleTheorem"): "13f5c7e9bdb554083250045c822ff2e18a015b10d7873d7c4fc6004003e3b92f",
    (RUNTIME, "RattleTyping"): "b10d0a3c70b90e626b5be04b3c40d973e4529c655ad73df0d8d3314fbf3ddf9d",
    (TARGET, "RattleBodies"): "ab8640a7192dc72f00edf23175a8897e764e9747ae6a2d70716c25e27db0abfe",
    (TARGET, "RattleTheorem"): "bb392afab82020f2229993b886ad87d3e22a1b8fa98f218cd9f38f14b0ca0d16",
    (VALIDATION, "RattleTheorem"): "d65c4ff4e3b2265812d15ece21a98a10d300f9282da9e876e2e4cede66ce903e",
    (TARGET, "RattleVerdict"): "0bce91b900cb50d139d8d57d0bc11a354082ccd1a9b05c97d13095f245673049",
    (TARGET, "RattlePublish"): "d1720f0d22ee173538a73fed98ccce7aba2417b202b61c3b6298031d2c0a63c5",
}


def digest(value):
    return sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def logs(link, receipt):
    records = receipt["logs"]
    require(records and all(sha(link / relative(k)) == v for k, v in records.items()), "receipt log drift")


def process(folder, stage, code):
    metrics = read(folder / f"{stage}.metrics.json")
    require(
        (folder / f"{stage}.exit").read_text().strip() == str(code)
        and metrics["timeout"] is False
        and metrics["exitCode"] == code
        and sha(folder / f"{stage}.log") == metrics["logSha256"],
        f"failed, stale or timed-out process record for {stage}",
    )


def test_driver(folder, stage, name, env):
    process(folder, stage, 0)
    require(
        read(folder / f"{stage}.command.json")
        == {
            "argv": [str(WORK / "engine-tests"), "--ignored", "--exact", name, "--nocapture"],
            "cwd": str(WORK),
            "stdinSha256": None,
            "timeoutSeconds": 2400 if stage == "engine" else 120,
        }
        and read(folder / f"{stage}.environment.json") == env,
        f"different operator test for {stage}",
    )
    log = (folder / f"{stage}.log").read_text()
    require(
        log.count("test " + name + " ...") == 1
        and log.count("test result: ok. 1 passed; 0 failed; 0 ignored;") == 1,
        "operator did not run",
    )


def files(rows):
    result = {}
    for row in rows:
        path = relative(row["path"])
        require(
            path not in result
            and row["digest"]["hashFunctionName"] == "SHA-256"
            and not row["symlinkTargetPath"],
            "duplicate or indirect spawn file",
        )
        result[path] = row["digest"]["hash"]
    return result


def producers(path, receipt, positive):
    """Match actual source, argv, process, exit and artifact hashes for every recorded action."""
    expected = {(a["target"], a["mnemonic"]): a for a in receipt["actions"]}
    require(len(expected) == len(receipt["actions"]), "repeated action record")
    app = {k: v for k, v in receipt["sources"].items() if k.startswith("app/")}
    seen, failed = {}, set()
    for row in spawns(path):
        key = label, action = row["targetLabel"], row["mnemonic"]
        require(key in expected and key not in seen, "wrong or repeated producer")
        claim = expected[key]
        inputs, outputs = files(row["inputs"]), files(row["actualOutputs"])
        require(
            row["runner"] == claim["runner"] == "processwrapper-sandbox"
            and row["cacheHit"] is False
            and row["exitCode"] == claim["exitCode"]
            and len(inputs) == claim["inputCount"]
            and digest(inputs) == claim["inputsSha256"]
            and outputs == claim["outputs"]
            and claim["output"] in row["listedOutputs"],
            "non-executed or mismatched action " + str(key),
        )
        seen[key] = inputs, outputs
        if row["exitCode"]:
            require(
                row["exitCode"] == 1
                and action == "RattleTheorem"
                and all(k.startswith(claim["output"] + ".cache/") for k in outputs),
                "failure outside theorem or product from a failed theorem",
            )
            failed.add(label)
        if not positive:
            require(action not in ("RattleVerdict", "RattlePublish"), "verdict or publication attempted")
        args = row["commandArgs"]
        require(key in COMMANDS and digest(args) == COMMANDS[key], "changed target or compiler arguments")
        if action != "RattlePublish":
            require(inputs[args[0]] == receipt["compilerSha256"], "different Rattle")
        for source in inputs.keys() & receipt["sources"].keys():
            require(inputs[source] == receipt["sources"][source], "different consumed program source")
        if label.startswith("//app:") and action in ("RattleBodies", "RattleTheorem"):
            wanted = {k: v for k, v in app.items() if action == "RattleTheorem" or k.startswith("app/src/")}
            require(
                {k: v for k, v in inputs.items() if k.startswith("app/")} == wanted,
                "changed source or disconnected proof",
            )
    require(seen.keys() == expected.keys(), "missing raw action")
    roles = set(seen)
    if positive:
        require(not failed and roles == COMMANDS.keys(), "missing clean production actions")
        verdict_in, verdict_out = seen[TARGET, "RattleVerdict"]
        upload_in, upload_out = seen[TARGET, "RattlePublish"]
        for stage, extension in (("RattleBodies", ".rtb"), ("RattleTheorem", ".theorem")):
            name = PREFIX + extension
            require(verdict_in[name] == seen[TARGET, stage][1][name], "disconnected verdict edge")
        require(
            verdict_out[PREFIX + ".verdict"]
            == upload_in[PREFIX + ".verdict"]
            == upload_out[PREFIX]
            == receipt["archivedSha256"],
            "disconnected checked ELF",
        )
    else:
        rejected = {TARGET, VALIDATION} if receipt["validationFailed"] else {TARGET}
        require(
            failed == rejected
            and roles == COMMANDS.keys() - {(TARGET, "RattleVerdict"), (TARGET, "RattlePublish")},
            "wrong rejected theorem or missing execution",
        )


def program(link, request, receipt, positive=False):
    """Correlate the sealed invocation, events, command and raw execution stream."""
    logs(link, receipt)
    invocation = receipt["invocation"]
    key = invocation["invocationId"]
    status = "SUCCESS" if positive else "BUILD_FAILURE"
    require(
        receipt["target"] == TARGET
        and receipt["compilerSha256"] == request["compilerSha256"]
        and invocation["workspace"] == request["workspace"]
        and invocation["status"] == status
        and invocation["bazel"] == "9.3.1"
        and re.fullmatch(r"[a-f0-9-]{36}", key),
        "different program invocation",
    )
    base = link / "program"
    process(base, "launch", 0 if positive else 1)
    command = read(base / "launch.command.json")
    args = command["argv"]
    require(
        command["cwd"] == request["workspace"]
        and command["executable"] == request["tools"]["bazel"]
        and command["environment"]
        == {
            "HOME": request["home"],
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": "/usr/bin:/bin",
            "TZ": "UTC",
        }
        and args
        == [
            "bazel",
            "--nosystem_rc",
            "--nohome_rc",
            "--batch",
            "build",
            "--define",
            "checked=off",
            "--lockfile_mode=error",
            "--jobs=4",
            "--disk_cache=" + str(Path(request["workspace"]).parent / "upstream-cache"),
            "--invocation_id=" + key,
            "--execution_log_json_file=" + request["evidence"] + "/program/spawns.json",
            "--build_event_json_file=" + request["evidence"] + "/program/events.jsonl",
            TARGET,
        ],
        "wrong build envelope",
    )
    starts, finishes = [], []
    with (base / "events.jsonl").open() as stream:
        for line in stream:
            event = json.loads(line)
            if "started" in event:
                starts.append(event["started"]["uuid"])
            if "finished" in event:
                finishes.append(event["finished"]["exitCode"]["name"])
    require(starts == [key] and finishes == [status], "unexpected build event stream")
    producers(base / "spawns.json", receipt, positive)
    return key
