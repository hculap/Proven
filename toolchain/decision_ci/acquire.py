"""Read original observations without candidate execution or status publication."""

import argparse
import os
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))

from toolchain.adjudication.transport import stream
from toolchain.ci.admission import require
from toolchain.cycle.fetch_checker import fetch
from toolchain.decision_ci import hosted
from toolchain.decision_ci.identity import (
    LOCK,
    ORIGINS,
    authorize,
    consumer_sources,
    differences,
    verify_operator,
)
from toolchain.decision_ci.publication import replay
from toolchain.trials.judge.records import direct, read, sha, token, tree, write

COMMON = {
    "evidence/" + p
    for p in (
        "admission/decision.json",
        "admission/ticket.json",
        "controller-status.log",
        "proven.sha256",
        "run-id",
        "runner.txt",
    )
}
SELECT = COMMON | {
    "evidence/cli/" + p
    for p in (
        "qualification.json",
        "operator.json",
        "report.json",
        "authority.json",
        "authority.sha256",
        "prove.json",
        "test.json",
        "mutate.json",
    )
}


def inspect(folder, archive, role, identity):
    """Scan all bytes. Only retain sidecars needed to select the accepted primary."""
    metadata = folder / "metadata"
    metadata.mkdir(mode=0o700)
    manifest, files = stream(
        archive, metadata, {"evidence"}, SELECT.__contains__, directories=True
    )
    evidence = metadata / "evidence"
    verify_operator(role, identity, evidence)
    if role == "negative":
        require(
            set(files) == COMMON, "unexpected artifact following failed checker import"
        )
        qualification = {}
    else:
        require(SELECT <= files.keys(), "missing primary qualification records")
        qualification = read(evidence / "cli/qualification.json")
        require(
            qualification["controllerRun"] == identity["run"]
            and qualification["subject"] == identity["decision"]["subject"]
            and qualification["controller"] == identity["decision"]["controller"]
            and qualification["status"] == "PASS"
            and qualification["scope"] == "PR"
            and qualification["source"] == identity["inputs"],
            "unrelated qualification",
        )
        identifier = token(qualification["runId"])
        run = f"evidence/cli/work/project/out/{identifier}/"
        require(
            files[run + "report.json"] == qualification["reportSha256"],
            "different original strict report",
        )
    return {"manifest": manifest, "files": len(files), "qualification": qualification}


def original(root, role):
    spec = ORIGINS[role]
    identity = authorize(role)
    host = hosted.host(spec["run"], spec["control"], role)
    folder = root / role
    folder.mkdir(mode=0o700)
    archive, pin = hosted.receive(folder, host, role)
    data = inspect(folder, archive, role, identity)
    entry = dict(identity, host=host, archive=pin, **data)
    if role == "negative":
        entry["causes"] = hosted.causes(host)
    entry["publication"] = replay(role, entry, entry["qualification"])
    write(folder / "original.json", entry)
    print(role, entry["publication"], "archive", pin, flush=True)
    return entry


def acquire(root, negative_only):
    os.umask(0o077)
    root.mkdir(mode=0o700)
    direct(root, True)
    index = {
        "differences": differences(),
        "production": consumer_sources(),
        "protection": hosted.protection(),
        "negative": original(root, "negative"),
    }
    if not negative_only:
        require(root == REPO / "out/decision-ci", "expected fresh hosted guest inputs")
        fetch(root / "checker")
        index["checker"] = read(REPO / LOCK)
        require(
            tree(root / "checker")
            == {
                "program": index["checker"]["programSha256"],
                "binding.json": index["checker"]["bindingSha256"],
            },
            "changed original checker",
        )
        index["primary"] = original(root, "primary")
    require(hosted.protection() == index["protection"], "required check changed")
    path = root / ("negative-only.json" if negative_only else "observed.json")
    write(path, index)
    print("sealed inputs", path.name, sha(path), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--negative-only", action="store_true")
    parser.add_argument("--out", type=Path, default=REPO / "out/decision-ci")
    args = parser.parse_args()
    acquire(args.out.absolute(), args.negative_only)
