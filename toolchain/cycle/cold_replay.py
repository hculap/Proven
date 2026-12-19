"""Reconcile the archived cold SDK tool experiment with its original command graph."""

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import audit, check_run, file_digest, require, spawns
from toolchain.invoke import sha
from toolchain.m0 import experiment, library, warm


def replay(folder, upstream, output):
    sdk = folder / "sdk"
    program = sdk / "program"
    compiler = library.read(REPO / "toolchain/compiler.lock.json")
    image = compiler["compilerSha256"]
    require(
        sha(sdk / "sdk.lock.json") == (sdk / "tools.sha256").read_text().strip(),
        "tool lock substitution",
    )
    origin = library.read(sdk / "sdk.lock.json")["origin"]
    require(
        origin == library.read(sdk / "origin.json")
        and origin["bootstrapRun"] == compiler["run"]
        and origin["compilerSha256"] == image,
        "origin mismatch",
    )
    require(
        origin["sourceRevision"] == (folder / "runner.txt").read_text().splitlines()[0],
        "different input revision",
    )
    require(
        "SDK input changed at lib/upstream/rattle/build/rattle"
        in (sdk / "substitution.log").read_text(),
        "no compiler substitution control",
    )
    worker = library.WORK / "evidence/sdk/program"
    record = audit(
        upstream / "rattle/tests/outside",
        program,
        "//:program",
        image,
        original=(library.WORK / "empty-run", worker),
    )
    require(
        record == library.read(program / "binding.json"), "different recorded binding"
    )
    require(
        library.read(program / "execute.command.json")["argv"]
        == [str(worker / "program")]
        and library.read(program / "execute.metrics.json")["exitCode"] == 0
        and (program / "execute.exit").read_text().strip() == "0",
        "execution mismatch",
    )

    def rows(hashes):
        for row in spawns(program / "spawns.json"):
            if not row["targetLabel"].startswith("@@rattle+//"):
                continue
            if row["mnemonic"] == "Genrule":
                check_run(row)
                require(
                    file_digest(row["actualOutputs"], warm.COMPILER) == image,
                    "stale compiler producer",
                )
            if hashes == (row["mnemonic"] == "Action"):
                yield row

    output.mkdir(exist_ok=False)
    experiment.library_evidence(output, image, rows(True), rows(False))
    proofs = {k: library.read(output / k) for k in library.PROJECTIONS}
    require(
        record
        == warm.check_inputs({"library": proofs, "compilerSha256": image}, program),
        "wrong inputs",
    )
    for path, digest in record["verdictInputs"].items():
        if "/external/rattle+/" in path:
            require(
                proofs["theorems.json"].get(path) == digest, "unexpected dependency"
            )
    return {
        "invocation": record["invocationId"],
        "elf": record["archivedSha256"],
        "library": library.canonical_digest(proofs),
        "source": origin["sourceRevision"],
        "run": (folder / "runner.txt").read_text().splitlines()[1],
        "binding": sha(program / "binding.json"),
        "actions": record["spawnCounts"],
        "dependencies": len(proofs["proof-edges.json"]),
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--upstream", type=Path, default=REPO / "out/upstream")
    args = cli.parse_args()
    print(
        json.dumps(
            replay(args.folder, args.upstream, args.output), indent=2, sort_keys=True
        )
    )
