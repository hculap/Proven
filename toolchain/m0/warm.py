"""Restore a measured development workspace without accepting cached program steps.

Run offline after authenticating the lock and package. Only the two upstream
labels receive a disk cache. Count reuse separately from current execution.
The original cold proof evidence remains mandatory.
"""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from toolchain.actions import (
    LIBRARY_STEPS,
    PINNED,
    action_digest,
    check_environment,
    check_run,
    file_digest,
    flags,
    logic_sources,
    require,
    spawns,
    tree_digest,
    unique,
)
from toolchain.build import BAZEL, LOCK, logging
from toolchain.invoke import run, sha, write
from toolchain.m0.library import canonical_digest, controller_inputs, read

TARGETS = ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"]
COMPILER = "bazel-out/k8-fastbuild/bin/external/rattle+/rattle"


def provenance(item, log):
    library = item["library"]
    require(
        canonical_digest(library) == item["librarySha256"], "invalid library projection"
    )
    products = library["proof-products.json"]
    logic = library["logic.json"]
    sources = library["logic-sources.json"]
    observed = {}
    counts = {"reused": 0, "executed": 0}
    records = []
    for event in spawns(log):
        step = event["mnemonic"]
        # Never populate a cache by executing application inputs here.
        owner = event["targetLabel"]
        if not step.startswith("Rattle"):
            require(
                owner.startswith("@@") and step not in ("TestRunner", "TestAction"),
                "unexpected target in upstream-only build",
            )
            continue
        require(
            step != "RattleTake" and owner.startswith("@@rattle+//"),
            "non-upstream or precomputed step",
        )
        check_environment(event["environmentVariables"], step)
        require(
            file_digest(event["inputs"], COMPILER) == item["compilerSha256"],
            "wrong compiler",
        )
        if event["cacheHit"]:
            require(
                event["runner"] == "disk cache hit"
                and event["exitCode"] == 0
                and not event["status"],
                "unexpected cache, runner or status",
            )
            counts["reused"] += 1
        else:
            check_run(event)
            counts["executed"] += 1
        if step in LIBRARY_STEPS:
            args = event["commandArgs"]
            out = unique(flags(args, "--output"), "proof output")
            require(
                out not in observed and out in event["listedOutputs"],
                "unbound or repeated proof output",
            )
            require(
                PINNED["proofActions"].get(out) == action_digest(owner, step, args),
                "changed library proof " + out,
            )
            if step == "RattleLogic":
                require(event["listedOutputs"] == [out], "logic output mismatch")
                actual = tree_digest(event["actualOutputs"], out)
                require(
                    actual == logic[out]
                    and logic_sources(event["inputs"]) == sources[out],
                    "different logic image or sources",
                )
            else:
                require(
                    out + ".cache" in event["listedOutputs"], "absent cache directory"
                )
                actual = file_digest(event["actualOutputs"], out)
                require(actual == products[out], "different proof product " + out)
                tree = unique(flags(args, "--checked-logic"), "checked logic")
                require(
                    logic[tree] == tree_digest(event["inputs"], tree),
                    "different consumed logic",
                )
            observed[out] = actual
        for path in event["listedOutputs"]:
            if path in products:
                require(
                    file_digest(event["actualOutputs"], path) == products[path],
                    "stale upstream product " + path,
                )
        records.append(
            {
                "step": step,
                "owner": owner,
                "runner": event["runner"],
                "cacheHit": event["cacheHit"],
                "outputs": event["listedOutputs"],
            }
        )
    required = {
        key
        for key in PINNED["proofActions"]
        if not key.endswith((".tests.contracts", ".tests.linked-theorem"))
    }
    require(observed.keys() == required, "unexpected library action coverage")
    return {
        "m0": item["runId"],
        "m0Receipt": item["receiptSha256"],
        "counts": counts,
        "proofProducts": observed,
        "actions": records,
        "logSha256": sha(log),
    }


def prepare(module, cache, lock, logs):
    item = read(lock)
    require(controller_inputs() == item["provenInputs"], "stale upstream configuration")
    require(
        cache.is_dir() and not cache.is_symlink(), "no authenticated development cache"
    )
    require(not logs.exists(), "existing log directory")
    result = run(
        module,
        logs,
        "upstream",
        [
            *BAZEL,
            "build",
            *LOCK,
            *logging(logs),
            "--disk_cache=" + str(cache),
            *TARGETS,
        ],
    )
    require(result.code == 0, "library build failed")
    record = provenance(item, logs / "spawns.json")
    record["lockSha256"] = sha(lock)
    write(logs / "reuse.json", record)
    print(json.dumps(record["counts"], sort_keys=True))
    return item


def check_inputs(item, bundle):
    record = read(bundle / "binding.json")
    library = item["library"]
    require(record["compilerSha256"] == item["compilerSha256"], "different compiler")
    require(
        record["logicInputs"] == library["logic.json"]
        and record["logicSources"] == library["logic-sources.json"],
        "different checked inputs",
    )
    for inputs in record["libraryInputs"].values():
        for path, digest in inputs.items():
            require(
                library["proof-products.json"].get(path) == digest,
                "unbound dependency " + path,
            )
    return record


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("module", "cache", "lock", "logs"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    prepare(
        args.module.resolve(),
        args.cache.absolute(),
        args.lock.resolve(),
        args.logs.absolute(),
    )
