"""Verify the small observer artifact. Never acquire the original large CI archive here."""

import argparse
import io
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))

from toolchain.adjudication.transport import BLOCK, scan
from toolchain.ci import qualification
from toolchain.ci.admission import git, object_id, require
from toolchain.decision_ci import hosted, identity, publication
from toolchain.trials.judge.records import checksum, direct, read, sha, tree, write


def expected():
    post = {
        "post-" + k + "-" + problem
        for k in ("receipt", "stdout", "final", "invocation")
        for problem in ("absent", "swapped")
    }
    post.update(
        ("post-" + k)
        for k in (
            "stage",
            "nonce",
            "request",
            "deny",
            "checker",
            "strict-absent",
            "strict-receipt",
            "report-receipt",
        )
    )
    ledger = {
        stage + "-" + k + "-" + problem
        for stage in ("authorize", "prove", "strict")
        for k in ("receipt", "stdout", "final")
        for problem in ("absent", "swapped")
    }
    ledger.update(
        "strict-" + k
        for k in (
            "truncated",
            "empty",
            "duplicated",
            "different-stage",
            "different-nonce",
            "different-request",
            "negative-result",
            "stderr",
            "exit",
            "mapping",
            "parent",
        )
    )
    ledger.update(("swapped-elf", "prove-replayed", "all-receipts-dropped"))
    groups = {
        "prepare.checker": {
            "checker-absent",
            "binding-absent",
            "checker-swapped",
            "binding-swapped",
            "pair-swapped",
        },
        "probe.admission": {"disposable-ticket"},
        "probe.review_report/anchor": {"missing-ledger"},
        "probe.review_report/report": {"missing-report"},
        "probe.review_report/authority": {"missing-grant", "changed-grant"},
        "prepare.read": {"missing-command-result"},
        "probe.review_report/command": {
            "reversed-command-result",
            "displaced-command-result",
        },
        "probe.review_report/ledger": ledger,
        "records.strict": post,
    }
    return {name: layer for layer, cases in groups.items() for name in cases}


def inspect_case(row, name, layer, seen):
    calls = [row[k] for k in ("before", "fault", "after")]
    before, fault, after = calls
    require(
        name == row["name"]
        and layer == row["layer"]
        and row["expected"] == fault.get("reason", fault.get("missing"))
        and fault["error"] in ("EvidenceError", "ValueError", "FileNotFoundError")
        and checksum(before["resultSha256"]) == after["resultSha256"]
        and before["stopNs"] <= fault["startNs"] <= fault["stopNs"] <= after["startNs"]
        and len(row["changes"]) == (2 if name == "pair-swapped" else 1),
        "wrong failure, restoration or ordering for " + name,
    )
    for call in calls:
        key = call["observer"]
        require(
            re.fullmatch("[0-9a-f]{32}", key)
            and key not in seen
            and 0 < call["startNs"] <= call["stopNs"],
            "missing or reused observation",
        )
        seen.add(key)
    for change in row["changes"]:
        require(
            checksum(change["before"]) != change["fault"]
            and (change["fault"] is None or checksum(change["fault"])),
            "empty fault",
        )


def original(index):
    require(
        index["production"] == identity.consumer_sources()
        and index["differences"] == identity.differences()
        and index["checker"] == read(REPO / identity.LOCK)
        and index["protection"] == hosted.protection(),
        "original consumer changed",
    )
    for role, spec in identity.ORIGINS.items():
        record = index[role]
        require(
            record["host"] == hosted.host(spec["run"], spec["control"], role)
            and record["publication"]
            == publication.replay(role, record, record["qualification"])
            and all(record[k] == v for k, v in identity.authorize(role).items())
            and checksum(record["archive"])
            and checksum(record["manifest"]),
            "observed source or status changed",
        )
    negative = index["negative"]
    require(
        negative["causes"] == hosted.causes(negative["host"]), "different failure phase"
    )
    primary = index["primary"]
    # This operator-side call also requires visibility of ruleset bypass actors.
    status, protection = qualification.live(
        primary["qualification"],
        primary["host"]["artifact"]["digest"][7:],
        primary["admission"],
    )
    require(status["id"] == primary["host"]["check"]["id"], "wrong active check")
    return protection


def inspect(root, control, run):
    lines = (root / "runner.txt").read_text().splitlines()
    require(
        len(lines) == 5 and lines[:3] == [control, str(run), "1"],
        "wrong observer worker",
    )
    folder = root / "review"
    report = read(folder / "review.json")
    files = tree(folder)
    files.pop("review.json")
    require(
        files == report["observations"]
        and report["scope"] == "AG05/protected-review-replay"
        and report["statusWrite"]
        is report["checkerRerun"]
        is report["applicationRun"]
        is False
        and 0 < report["startedNs"] < report["finishedNs"],
        "unexpected observation scope",
    )
    index = read(folder / "original.json", report["reviewedInputsSha256"])
    positive = read(folder / "positive.json", report["positiveAndRestoredSha256"])
    before = read(folder / "before.json", report["beforeAndAfterSha256"])
    require(
        before == read(folder / "after.json", report["beforeAndAfterSha256"])
        and positive
        == read(folder / "restored.json", report["positiveAndRestoredSha256"]),
        "unrestored positive or inputs",
    )
    require(
        positive["production"] == index["primary"]["qualification"]
        and positive["production"]["runId"] == report["run"]
        and positive["sessions"][-1]["receipt"] == positive["production"]["receipt"]
        and positive["checker"]["elf"] == index["checker"]["programSha256"]
        and checksum(report["beforeAndAfterSha256"]),
        "different restored decision",
    )
    cases = expected()
    require(
        tree(folder / "controls").keys() == {name + ".json" for name in cases}
        and len(cases) == report["controls"],
        "missing or unexpected control",
    )
    seen = set()
    baseline = {
        group + "/" + key: value
        for group, content in before.items()
        for key, value in content.items()
    }
    for name, layer in cases.items():
        row = read(folder / "controls" / (name + ".json"))
        inspect_case(row, name, layer, seen)
        require(
            all(
                baseline[change["path"]] == change["before"]
                for change in row["changes"]
            ),
            "unrelated mutation input",
        )
    actual = read(folder / "publisher.json")
    require(
        actual == publication.controls(index)
        and len(actual["refusals"]) == report["publisherRefusals"] == 9
        and len(actual["postCheck"]) == report["digestExchanges"] == 3,
        "missing publisher control",
    )
    return original(index)


def bounded_archive(archive, destination):
    limit = 64 * BLOCK
    with subprocess.Popen(
        ["/usr/bin/zstd", "-dqc", "--", archive],
        env={},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
    ) as proc:
        buf = proc.stdout.read(limit + 1)
        if len(buf) > limit:
            proc.kill()
            raise ValueError("observer archive exceeds 64 MiB")
        require(proc.wait() == 0, "observer decompression failed")
    return scan(
        io.BytesIO(buf), destination, {"record"}, lambda _: True, directories=True
    )


def collect(root, control, run):
    os.umask(0o077)
    object_id(control)
    require(
        run > 0
        and not git(
            "diff",
            "--name-only",
            control,
            "--",
            "toolchain/decision_ci",
            hosted.SUPPLEMENT,
            "toolchain/guest.sh",
        ),
        "use the pinned observer revision",
    )
    root.mkdir(mode=0o700)
    direct(root, True)
    source = hosted.host(run, control)
    archive, pin = hosted.receive(root, source, keep=True)
    metadata = root / "payload"
    metadata.mkdir(mode=0o700)
    manifest, files = bounded_archive(archive, metadata)
    config = inspect(metadata / "record", control, run)
    write(
        root / "authenticated.json",
        {
            "source": source,
            "protection": config,
            "archiveSha256": pin,
            "checksumsSha256": manifest,
            "reviewSha256": files["record/review/review.json"],
            "observations": len(expected()),
        },
    )
    print("verified observation", root, sha(root / "authenticated.json"))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--out", required=True, type=Path)
    cli.add_argument("--control", required=True)
    cli.add_argument("--run", required=True, type=int)
    args = cli.parse_args()
    collect(args.out.absolute(), args.control, args.run)
