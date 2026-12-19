"""Measure Bazel instrumentation and inspect upstream plans without running Rattle."""

import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from toolchain.actions import (
    LIBRARY_STEPS,
    PINNED,
    EvidenceError,
    action_digest,
    check_environment,
    check_run,
    events,
    flags,
    require,
    spawns,
    tree_digest,
    unique,
)
from toolchain.build import BAZEL, LOCK, logging
from toolchain.invoke import run


def graph(root, folder, query):
    graph_file = folder / "plan.json"
    status = run(
        root,
        folder,
        "analysis",
        [
            *BAZEL,
            "aquery",
            *LOCK,
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
            query,
        ],
        stdout=graph_file,
    )
    require(status.code == 0, "analysis failed")
    graph = json.loads(graph_file.read_bytes())
    targets = {t["id"]: t["label"] for t in graph["targets"]}
    for item in graph["actions"]:
        yield targets[item["targetId"]], item["mnemonic"], item.get("arguments", [])


def main():
    work = Path.cwd()
    evidence = work / "evidence"
    root = work / "external"
    folder = evidence / "calibrate"
    shutil.copytree(HERE / "measure", root / "measure")
    target = "//measure:measure"
    disk = "--disk_cache=" + str(work / "sample-cache")
    status = run(
        root, folder, "build", [*BAZEL, "build", *LOCK, disk, *logging(folder), target]
    )
    require(status.code == 0, "tree measurement failed")
    observed = events(folder / "events.jsonl", target, disk_cache=work / "sample-cache")
    command = json.loads((folder / "build.command.json").read_bytes())
    require(
        "--invocation_id=" + observed["invocationId"] in command["argv"],
        "wrong event identity",
    )
    print("Bazel event binding", observed)
    produced, consumed = {}, {}
    for record in spawns(folder / "spawns.json"):
        check_run(record)
        require(record["targetLabel"] == target, "wrong logged target")
        tree = "bazel-out/k8-fastbuild/bin/measure/digests"
        if record["mnemonic"] == "GatherDigest":
            check_environment(record["environmentVariables"], "RattleTheorem")
            produced = tree_digest(record["actualOutputs"], tree)
        if record["mnemonic"] == "ReadDigest":
            consumed = tree_digest(record["inputs"], tree)
    require(produced and produced == consumed, "changed tree digest")
    print("tree digest", consumed)
    # A new output base should reuse the two hash actions. Verify the
    # distinction between this result and direct execution on the same host.
    second = work / "separate"
    shutil.copytree(root, second, ignore=shutil.ignore_patterns("bazel-*"))
    cached = evidence / "cache-hit"
    status = run(
        second,
        cached,
        "build",
        [*BAZEL, "build", *LOCK, disk, *logging(cached), target],
    )
    require(status.code == 0, "developer cache measurement failed")
    second_events = events(
        cached / "events.jsonl", target, disk_cache=work / "sample-cache"
    )
    try:
        events(cached / "events.jsonl", target)
    except EvidenceError as exc:
        require(str(exc) == "unexpected disk cache", str(exc))
        print("rejected unapproved cache option")
    else:
        raise EvidenceError("accepted an unapproved disk cache")
    require(
        second_events["invocationId"] != observed["invocationId"], "stale execution"
    )
    rejected = []
    for record in spawns(cached / "spawns.json"):
        require(record["targetLabel"] == target and record["cacheHit"], "no disk hit")
        try:
            check_run(record)
        except EvidenceError as exc:
            require(str(exc) == "cached spawn cannot prove execution", str(exc))
            rejected.append(record["mnemonic"])
            print("rejected", record["runner"], record["mnemonic"], exc)
    require(sorted(rejected) == ["GatherDigest", "ReadDigest"], "accepted disk hit")
    names = set()
    for owner, mnemonic, args in graph(
        work / "upstream/rattle", evidence / "cat-plan", "deps(//tests/programs/cat)"
    ):
        if owner == "//tests/programs/cat:cat" and mnemonic in {
            "RattleTheorem",
            "RattlePublish",
            "RattleVerdict",
        }:
            print(owner, mnemonic, args[:6])
            if mnemonic != "RattlePublish":
                require(
                    args[0] == "bazel-out/k8-fastbuild/bin/rattle",
                    "unexpected compiler path",
                )
            names.add(mnemonic)
    require(len(names) == 3, "unexpected cat plan")
    count = 0
    for owner, mnemonic, args in graph(
        root,
        evidence / "library-plan",
        "deps(set(@rattle//library/std @rattle//bazel:checked_linux_logic))",
    ):
        if mnemonic in LIBRARY_STEPS:
            output = unique(flags(args, "--output"), "library output")
            require(
                action_digest(owner, mnemonic, args) == PINNED["proofActions"][output],
                "unexpected dependency digest",
            )
            count += 1
    print("checked library plans", count)
    require(count > 0, "empty library plan")
    print("no Rattle action executed")


if __name__ == "__main__":
    main()
