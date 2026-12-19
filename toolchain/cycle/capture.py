"""Re-audit an external warm-library control and authenticate its development inputs."""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain import artifacts
from toolchain.actions import audit, require, sha
from toolchain.m0 import library, warm


def capture(run, commit, dest):
    meta = artifacts.run_info(run, commit, "recheck")
    require(meta["branch"] == "feat/proven-native", "unexpected operator branch")
    data = artifacts.lookup(run, "cycle-" + str(meta["attempt"]))
    artifacts.download(data, dest / "original")
    library.unpack(
        dest / "original/cycle.tar.zst", dest / "review", ("evidence", "checksums.txt")
    )
    hashes = library.checked_files(dest / "review")
    e = dest / "review/evidence"
    rev, run_id, attempt, *_ = (e / "runner.txt").read_text().splitlines()
    require(
        [rev, run_id, attempt] == [commit, str(run), str(meta["attempt"])],
        "stale inputs",
    )
    require((e / "controller-status.log").read_bytes() == b"", "operator changed")
    for path, digest in library.controller_inputs().items():
        require(
            artifacts.read_sum(e, "proven.sha256", path) == digest,
            "unexpected operator input " + path,
        )
    lock = REPO / "toolchain/library.lock.json"
    item = library.read(lock)
    require(sha(lock) == hashes["library.lock.json"], "different upstream proof lock")
    require(
        sha(REPO / "toolchain/compiler.lock.json") == hashes["compiler.lock.json"],
        "different compiler",
    )
    workspace = library.WORK / "external"
    original = library.WORK / "evidence/outside"
    bundle = e / "outside"
    bound = audit(
        REPO / "out/upstream/rattle/tests/outside",
        bundle,
        "//:program",
        item["compilerSha256"],
        original=(workspace, original),
    )
    require(
        bound == warm.check_inputs(item, bundle), "inconsistent application evidence"
    )
    require((bundle / "execute.exit").read_text().strip() == "0", "execution failed")
    require(
        library.read(bundle / "execute.command.json")["argv"]
        == [str(original / "program")],
        "different program invoked",
    )
    reused = warm.provenance(item, e / "upstream/spawns.json")
    reused["lockSha256"] = sha(lock)
    require(reused == library.read(e / "upstream/reuse.json"), "unexpected reuse")
    dev = artifacts.lookup(run, "trial-inputs-" + str(meta["attempt"]))
    artifacts.download(dev, dest / "dev")
    archive = dest / "dev/program.dev.tar.gz"
    digest = artifacts.read_sum(e, "dev.sha256", archive.name)
    require(digest == sha(archive), "different trial inputs")
    return {
        **meta,
        "measurement": data,
        "development": dev,
        "archive": str(archive),
        "developerSha256": digest,
        "compilerSha256": item["compilerSha256"],
        "reuse": reused["counts"],
        "externalElfSha256": bound["archivedSha256"],
        "verdict": bound["verdictSha256"],
        "upstreamRun": item["runId"],
        "checksumsSha256": sha(dest / "review/checksums.txt"),
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("run", type=int)
    cli.add_argument("commit")
    cli.add_argument("dest", type=Path)
    args = cli.parse_args()
    print(
        json.dumps(capture(args.run, args.commit, args.dest), indent=2, sort_keys=True)
    )
