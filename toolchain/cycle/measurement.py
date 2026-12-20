"""Authenticate a hosted measurement and all its recorded input paths."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain import artifacts
from toolchain.actions import require, sha
from toolchain.m0 import library, warm


def git(*args):
    return subprocess.check_output(["git", "-C", str(REPO), *args])


def tracked(commit):
    # Use the requested immutable commit, never a later working directory.
    items = git("ls-tree", "-rz", commit).split(b"\x00")
    out = {}
    for entry in items[:-1]:
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        name = name.decode("utf8")
        require(
            kind == b"blob" and mode in (b"100644", b"100755"),
            "link or submodule in operator",
        )
        require(name not in out and not set(name).intersection("\n\r\\"), "bad path")
        out[name] = hashlib.sha256(git("cat-file", "blob", oid.decode())).hexdigest()
    return out


def capture(run, commit, dest, workflow):
    meta = artifacts.run_info(run, commit, workflow)
    branch = "ci/proven-acceptance" if workflow == "qualification" else "feat/proven-native"
    require(meta["branch"] == branch, "unexpected operator branch")
    data = artifacts.lookup(run, workflow + "-" + str(meta["attempt"]))
    require(not dest.exists(), "use a new empty destination")
    artifacts.download(data, dest / "original")
    archive = dest / "original" / (workflow + ".tar.zst")
    library.unpack(archive, dest / "review", ("evidence", "checksums.txt"))
    hashes = library.checked_files(dest / "review")
    evidence = dest / "review/evidence"
    run_id = "gh-{}-{}".format(run, meta["attempt"])
    require((evidence / "run-id").read_text() == run_id + "\n", "different run")
    subject = commit
    if workflow == "qualification":
        from toolchain.ci.admission import verify

        statement = (evidence / "admission/ticket.json").read_bytes()
        grant = verify(commit, statement)
        decision = library.read(evidence / "admission/decision.json")
        require(decision == {
            **grant, "status": "ADMITTED", "phase": "policy", "exit": 0, "candidateExecuted": False
        }, "admission mismatch")
        subject = grant["subject"]
        meta["subject"] = subject
        meta["baseline"] = grant["baseline"]
        meta["admissionSha256"] = sha(evidence / "admission/decision.json")
    require(
        (evidence / "runner.txt").read_text().splitlines()[:3]
        == [subject, str(run), str(meta["attempt"])],
        "stale worker",
    )
    require(
        (evidence / "controller-status.log").read_bytes() == b"", "operator changed"
    )
    inputs = tracked(subject)
    require(
        (evidence / "proven.sha256").read_text().splitlines()
        == [d + "  " + p for p, d in inputs.items()],
        "checkout did not match commit",
    )
    for path, digest in library.controller_inputs().items():
        require(inputs.get(path) == digest, "lock drift " + path)
    if workflow == "controller":
        item = library.read(HERE / "acceptance.lock.json")
        require(inputs["toolchain/cycle/acceptance.lock.json"] == sha(HERE / "acceptance.lock.json"),
                "checker lock changed")
        worker = library.WORK / "checker"
        require((evidence / "checker.sha256").read_text().splitlines() ==
                [item[k] + "  " + str(worker / file) for k, file in [
                    ("programSha256", "program"), ("bindingSha256", "binding.json")]],
                "different program")
        reused = dict(counts=None)
    else:
        for pin in ("compiler.lock.json", "library.lock.json"):
            require(
                hashes[pin] == inputs["toolchain/" + pin] == sha(REPO / "toolchain" / pin),
                "different " + pin,
            )
        item = library.read(evidence / "library.lock.json")
        reused = warm.provenance(item, evidence / "upstream/spawns.json")
        reused["lockSha256"] = hashes["library.lock.json"]
        require(
            reused == library.read(evidence / "upstream/reuse.json"), "unexpected reuse"
        )
    return dict(
        **meta,
        runId=run_id,
        artifact=data,
        compilerSha256=item["compilerSha256"],
        reuse=reused["counts"],
        checksumsSha256=sha(dest / "review/checksums.txt"),
        inputsSha256=hashes["proven.sha256"],
        archiveSha256=sha(archive),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("workflow", choices=("m1", "link", "acceptance", "m2", "m3", "samples", "devtest", "controller", "history", "cli", "mcp", "sensitivity", "distribution", "qualification"))
    parser.add_argument("run", type=int)
    parser.add_argument("commit")
    parser.add_argument("dest", type=Path)
    args = parser.parse_args()
    print(
        json.dumps(
            capture(args.run, args.commit, args.dest, args.workflow),
            sort_keys=True,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
