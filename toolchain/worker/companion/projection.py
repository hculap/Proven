"""Reconstruct the commissioning library ledger from executed Bazel spawns."""

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))
from toolchain import actions
from toolchain.worker.companion import client, stage
from toolchain.worker.companion.stage import require

BIN = "bazel-out/k8-fastbuild/bin/external/rattle+/"
DRIVER = BIN + "rattle"
SOURCE = "external/rattle+/build/rattle"
STEPS = {
    "Genrule": 1, "Action": 4, "RattleLogic": 2, "RattleBodies": 7,
    "RattleInterface": 7, "RattleContracts": 7, "RattleObject": 7,
    "RattleTheorem": 14, "RattleTyping": 7,
}


def digest(value):
    return hashlib.sha256(json.dumps(
        value, separators=(",", ":"), sort_keys=True, ensure_ascii=False, allow_nan=False,
    ).encode()).hexdigest()


def artifacts(items):
    result = {}
    for item in items:
        key, value = item["path"], item["digest"]
        require(
            type(key) is str and key.startswith(("external/", BIN))
            and all(part not in ("", ".", "..") for part in key.split("/"))
            and key not in result and item["symlinkTargetPath"] == ""
            and value["hashFunctionName"] == "SHA-256"
            and re.fullmatch(r"[a-f0-9]{64}", value["hash"]), "bad upstream artifact",
        )
        result[key] = value["hash"]
    return result


def normalized(rows, driver, *, restored):
    """Match the Rust upstream ledger, independently checking the whole producer join.

    Keep a second fingerprint over commands, sources and dependencies before
    comparing different compiler images. Only the installed client source and
    derived artifact bytes may differ. Never normalize the ledger used to admit
    the current compiler.
    """
    require(type(restored) is bool and Counter(row["mnemonic"] for row in rows) == STEPS,
            "wrong upstream roles")
    sources, consumed, produced, steps, blueprint = {}, {}, {}, {}, {}
    for row in rows:
        mnemonic = row["mnemonic"]
        owner = row["targetLabel"]
        listed = sorted(row["listedOutputs"])
        require(
            listed and len(set(listed)) == len(listed) and listed[0] not in steps
            and all(p.startswith(BIN) for p in listed) and owner.startswith("@@rattle+//")
            and type(row["exitCode"]) is int and row["exitCode"] == 0 and row["status"] == ""
            and row["cacheHit"] is restored and row["metrics"]["startTime"],
            "foreign, failed, stale or duplicate producer",
        )
        if restored:
            require(row["runner"] == "disk cache hit", "missing restoration")
        else:
            actions.check_run(row)
            require(row["runner"] in ("processwrapper-sandbox", "linux-sandbox"), "no sandbox")
        variables = row["environmentVariables"]
        env = {v["name"]: v["value"] for v in variables}
        require(len(env) == len(variables), "repeated environment key")
        inputs, outputs = artifacts(row["inputs"]), artifacts(row["actualOutputs"])
        require(not produced.keys() & outputs.keys()
                and all(k.startswith(BIN) and any(k == f or k.startswith(f + "/")
                                                   for f in listed) for k in outputs),
                "multiple or unlisted upstream outputs")
        if mnemonic.startswith("Rattle"):
            require(inputs[DRIVER] == driver, "wrong upstream client")
        if mnemonic == "Genrule":
            require(outputs == {DRIVER: driver} and inputs[SOURCE] == driver,
                    "changed Genrule compiler")
        current = [owner, mnemonic, row["commandArgs"], env, listed]
        steps[listed[0]] = digest([*current, inputs, outputs])
        dependencies = []
        for name, value in inputs.items():
            direct = name.startswith("external/")
            table = sources if direct else consumed
            require(table.setdefault(name, value) == value, "mixed producer identities")
            if not direct:
                dependencies.append(name)
        blueprint[listed[0]] = [*current, sorted(n for n in inputs if n.startswith("external/")),
                                sorted(dependencies)]
        produced.update(outputs)
    require(produced[DRIVER] == driver and sources[SOURCE] == driver
            and all(produced.get(k) == v for k, v in consumed.items()),
            "upstream producer and consumer do not match")
    sources[SOURCE] = stage.ORIGINAL
    return {
        "upstreamProjectionSha256": digest(steps),
        "sourcesSha256": digest(sources),
        "actionsSha256": digest(blueprint),
        "productsSha256": digest(produced),
        "steps": steps, "products": produced,
    }


# Reconstructed independently from the authenticated SDK restore in 50890217734.
# The same rows reconstitute the original Rust f408e5de… ledger. The driver
# substitution is legal only for the separate, unapproved engineering mirror.
PRISTINE_SOURCES = "c46f18c341a0d336a90c2510e38fc01d344ec47561e65a951a7c33ca875c72f5"
PRISTINE_ACTIONS = "517b94ae0f93411b45ccaf7e4e06fd4d11402d83473c29683bfcdcc04e8c65cf"


def check_basis(ledger):
    require(ledger["sourcesSha256"] == PRISTINE_SOURCES
            and ledger["actionsSha256"] == PRISTINE_ACTIONS, "unexpected library inputs or rules")


def reconstruct(log, folder, compiler, *, restored, cold=None):
    """Cold builds use the original M0 checks, including all 179 proof edges.

    Restoration instead must recover every action and every product of that
    exact cold run. Never classify a hit as an executed theorem.
    """
    from toolchain.m0 import experiment, library
    from toolchain.invoke import sha, write

    require(compiler == client.CLIENT and (cold is not None) is restored, "wrong ledger inputs")
    previous = sha(log)
    rows = list(actions.spawns(log))
    ledger = normalized(rows, compiler, restored=restored)
    check_basis(ledger)
    require(ledger["upstreamProjectionSha256"] != stage.ORIGINAL_LEDGER,
            "original ledger cannot authorize the new compiler")
    folder.mkdir()
    if not restored:
        hashes = [r for r in rows if r["mnemonic"] == "Action"]
        experiment.library_evidence(folder, compiler, hashes, rows)
        projection = {k: library.read(folder / k) for k in library.PROJECTIONS}
        stage.library(projection)
        ledger.update(library=projection, librarySha256=library.canonical_digest(projection))
    else:
        require(all(cold[k] == v for k, v in ledger.items()), "incomplete library restore")
        stage.library(cold["library"])
        require(cold["librarySha256"] == library.canonical_digest(cold["library"]),
                "restored projection changed")
        ledger.update(library=cold["library"], librarySha256=cold["librarySha256"])
    require(previous == sha(log), "execution record changed")
    ledger.update(format="proven.commission-ledger.v1", spawnsSha256=previous,
                  compilerSha256=compiler, restored=restored, releaseCredit=False)
    write(folder / "projection.json", ledger)
    return ledger
