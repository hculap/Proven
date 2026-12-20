"""Acquire and compare T13 supplements. No command, Python or image loaded from an archive."""

import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
if not __package__:
    sys.path.insert(0, str(REPO))
    __package__ = "toolchain.trials.extension"

from toolchain import artifacts
from toolchain.ci.admission import git
from toolchain.cycle.measurement import tracked
from toolchain.trials.archive import entries
from toolchain.trials.assess import stream
from toolchain.trials.channel import canonical, identity, require
from toolchain.trials.judge.records import (
    checksum,
    direct,
    exact,
    read,
    sha,
    tree,
    write,
)

from . import guest, inputs, queue, records


def ticket(path, pin):
    info = exact(read(path, checksum(pin)), "assignment control sha256")
    doc = info["assignment"]
    require(
        identity(info) == pin
        and info["sha256"] == identity(doc)
        and git("rev-parse", "HEAD").decode().strip() == doc["source"]
        and not git("status", "--porcelain", "--untracked-files=all"),
        "use a clean checkout of the reviewed operator source",
    )
    queue.verify(doc)
    queue.check_commit(info["control"], doc)
    return info


def remote(number, package, trial):
    doc, commit = package["assignment"], package["control"]
    require(
        type(number) is int and number > 0 and trial in doc["archives"],
        "different trial",
    )
    run = artifacts.api(f"runs/{number}")
    require(
        run["id"] == number
        and run["head_sha"] == commit
        and run["head_branch"] == queue.BRANCH
        and run["event"] == "push"
        and run["path"] == queue.WORKFLOW
        and run["run_attempt"] == 1
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == artifacts.REPO
        and run["actor"]["login"] == run["triggering_actor"]["login"] == "hculap",
        "wrong repository, workflow, controller, actor or attempt",
    )
    jobs = artifacts.api(f"runs/{number}/attempts/1/jobs?per_page=100")["jobs"]
    [registry] = [j for j in jobs if j["name"] == "registry"]
    [job] = [j for j in jobs if j["name"] == f"extension ({trial})"]
    require(
        registry["conclusion"] == "success"
        and all(
            j["run_id"] == number
            and j["run_attempt"] == 1
            and j["head_sha"] == commit
            and j["status"] == "completed"
            and "ubuntu-24.04" in j["labels"]
            for j in (registry, job)
        ),
        "missing controller admission or wrong hosted job",
    )
    return {
        "run": number,
        "runUrl": run["html_url"],
        "source": doc["source"],
        "control": commit,
        "ticketSha256": identity(package),
        "trial": trial,
        "registry": registry["id"],
        "worker": {
            k: job[k]
            for k in (
                "name",
                "id",
                "labels",
                "runner_name",
                "started_at",
                "completed_at",
                "conclusion",
                "html_url",
            )
        },
        "artifact": artifacts.lookup(number, f"extension-{trial}-1"),
    }


def check_record(root, package, data):
    """The authenticated package is checkable offline, even after artifacts expire."""
    metadata = data["acquisition"]
    control = package["control"]
    trial = metadata["trial"]
    doc = package["assignment"]
    row = doc["approval"]["trials"][trial]
    evidence = root / "raw/evidence"
    record = evidence / "extension"
    observed = read(record / "input.json")
    issued = read(record / "authority/receipt.json", row["receiptSha256"])
    projection = read(record / "authority/projection.json", row["projectionSha256"])
    authority = read(record / "authority/grant/authority.json", row["authoritySha256"])
    worker = read(record / "worker/report.json", row["reportSha256"])
    supplement = read(record / "supplement.json")
    files = tree(record)
    files.pop("supplement.json")
    sealed = read(record / "ticket.json", package["sha256"])
    require(
        metadata["control"] == control
        and metadata["ticketSha256"] == identity(package)
        and metadata["source"] == doc["source"]
        and metadata["worker"]["conclusion"] == "success"
        and canonical(sealed) == canonical(doc)
        and read(evidence / "worker.json")["input"]
        == doc["archives"][trial]
        == observed["acquisition"]
        and (evidence / "run-id").read_text() == f"gh-{metadata['run']}-1\n"
        and (evidence / "runner.txt").read_text().splitlines()[:3]
        == [control, str(metadata["run"]), "1"],
        "different supplement workflow or original worker",
    )
    require(
        supplement["format"] == "proven.extension.observed.v1"
        and supplement["scope"] == "SUPPLEMENTAL_ONLY"
        and supplement["status"] == "PASS"
        and supplement["trial"] == observed["trial"] == issued["trialId"] == trial
        and supplement["worker"] == observed["issuance"] == row
        and supplement["ticketSha256"] == package["sha256"]
        and supplement["archiveSha256"] == observed["acquisition"]["archiveSha256"]
        and supplement["inputSha256"] == identity(observed)
        and supplement["logs"] == files
        and observed["approvalSha256"] == doc["approvalSha256"]
        and observed["original"] == doc["approval"]["original"]
        and observed["sdkSha256"] == doc["approval"]["sdkSha256"]
        and observed["policySha256"] == doc["approval"]["policySha256"]
        and observed["preapprovalSha256"] == doc["approval"]["reviewSha256"]
        and supplement["absentParticipantDiagnostics"]
        == observed["history"]["absentDiagnostics"]
        and supplement["sourceId"] == observed["history"]["sourceId"],
        "different input, approvals or supplement receipt",
    )
    require(
        issued["mode"] == inputs.PROFILES[row["profile"]]
        and observed["diff"] == projection["diff"]
        and observed["source"] == projection["app"] == authority["reviewed"]
        and observed["bundleSha256"] == identity(authority["bundleFiles"])
        and authority["application"] == str(inputs.DEST / row["snapshot"] / "project")
        and worker["run"]["status"] == "PASS"
        and worker["run"]["profile"] == "extension"
        and worker["run"]["scope"] == "STANDALONE"
        and worker["run"]["runId"] == row["runId"]
        and len(worker["operations"]) == 5
        and {op["operationId"] for op in worker["operations"]} == records.ROUTES
        and set(worker["checks"]["required"]) == records.CLAIMS
        and observed["publication"]["fullProgram"] is True
        and worker["build"]["publishedSha256"]
        == worker["build"]["verdictSha256"]
        == worker["build"]["executedSha256"]
        == row["elfSha256"]
        and read(record / "worker/bin/publication.json")["identity"] == row["elfSha256"]
        and not (record / "worker/diagnostics.jsonl").read_bytes(),
        "worker scope differs from the accepted standalone publication",
    )
    measured = read(record / "production/audit.json")
    harness = read(record / "production/audit-tests.json")
    control = read(record / "production/audit-control.json")
    require(
        measured["binding"]
        == harness["binding"]
        == control["binding"]
        == read(record / "worker/binding-audit.json")
        and measured["program"]["archivedSha256"]
        == harness["program"]["archivedSha256"]
        == control["program"]["archivedSha256"]
        == row["elfSha256"]
        and harness["tests"]["programElfSha256"] == row["elfSha256"]
        and measured["tests"] is control["tests"] is None
        and measured["prior"] == harness["prior"] == control["prior"]
        and read(record / "inspect.json")["run"] == row["runId"],
        "missing linked replay",
    )
    wire = guest.wire(record, trial, row, observed)
    generation = read(record / "generation.json")
    schema = read(record / "schema.json")
    require(
        generation["runId"] == schema["runId"] == row["runId"]
        and generation["suite"] == "T02"
        and schema["suite"] == "T06"
        and generation["status"] == schema["status"] == "PASS"
        and generation["profile"] == schema["profile"] == "extension"
        and not generation["failures"]
        and generation["cases"]
        and generation["generation"]["quantitySources"]
        and generation["generation"]["files"]
        == observed["generated"]
        == tree(record / "T02/identical/1/output")
        == tree(record / "T02/identical/2/output")
        and sha(record / "worker/openapi.json") == inputs.EXTENSION_OAS
        and set(schema["sha256"].values()) == {inputs.EXTENSION_OAS}
        and len(schema["operations"]) == 4
        and schema["wire"]["productionSha256"] == row["elfSha256"]
        and schema["wire"]["recordSha256"]
        == sha(record / "terminal/output/judge/oracle/wire.json")
        and supplement["completeWireCoverage"] is wire["completeWireCoverage"] is True
        and supplement["publication"] == wire["sha256"]
        and supplement["requests"]
        == {k: v["exchanges"] for k, v in wire["results"].items()},
        "foreign generation, OpenAPI or incomplete wire results",
    )
    return observed, supplement


def closure(root, package, data):
    raw = root / "raw"
    info = data["acquisition"]
    expected = info["control"] + " extension " + info["trial"] + "\n"
    require(
        (raw / "state/archive-identity.txt").read_text() == expected
        and tree(raw)
        == {
            "checksums.txt": data["checksumsSha256"],
            **entries((raw / "checksums.txt").read_bytes()),
        }
        and tree(root / "download") == {"extension.tar.zst": data["archiveSha256"]},
        "different archive or unobserved evidence change",
    )
    source = raw / "evidence/proven.sha256"
    if info["worker"]["conclusion"] == "success" or source.exists():
        require(
            entries(source.read_bytes()) == tracked(package["control"]),
            "mixed operator tree",
        )


def fetch(args):
    package = ticket(args.ticket, args.ticket_sha256)
    meta = remote(args.run, package, args.trial)
    root = args.out
    direct(root.parent, True)
    root.mkdir(mode=0o700)
    write(root / "worker.json", meta)
    write(root / "ticket.json", package)
    dest = root / "download"
    artifacts.download(meta["artifact"], dest)
    require(remote(args.run, package, args.trial) == meta, "acquisition changed")
    path = dest / "extension.tar.zst"
    total, count, size, retained = stream.inspect(path, root / "raw", False)
    require(retained == size, "partial supplemental evidence")
    record = {
        "format": "proven.extension.archive.v1",
        "acquisition": meta,
        "checksumsSha256": total,
        "members": count,
        "bytes": size,
        "archiveSha256": sha(path),
    }
    closure(root, package, record)
    write(root / "authenticated.json", record)
    print("authenticatedSha256", identity(record), flush=True)
    require(
        meta["worker"]["conclusion"] == "success",
        "worker failed, preserved full authenticated logs",
    )
    _, result = check_record(root, package, record)
    print("supplementSha256", identity(result), flush=True)


def archived(root, pin):
    data = read(root / "authenticated.json", checksum(pin))
    require(
        data["format"] == "proven.extension.archive.v1" and identity(data) == pin,
        "untrusted worker",
    )
    package = ticket(root / "ticket.json", data["acquisition"]["ticketSha256"])
    closure(root, package, data)
    observation, _ = check_record(root, package, data)
    return data["acquisition"], observation


def pair(first, second):
    left, a = first
    right, b = second
    old = a["issuance"]
    new = b["issuance"]
    require(
        old["profile"] == "t13"
        and new["profile"] == "t13-replay"
        and a["trial"] == left["trial"] != right["trial"] == b["trial"]
        and left["worker"]["id"] != right["worker"]["id"]
        and a["acquisition"]["job"] != b["acquisition"]["job"]
        and a["acquisition"]["control"] != b["acquisition"]["control"]
        and a["acquisition"]["run"] != b["acquisition"]["run"]
        and a["acquisition"]["clientSha256"]
        and b["acquisition"]["clientSha256"] is None
        and old["runId"] != new["runId"]
        and old["receiptSha256"] != new["receiptSha256"]
        and old["strictRecordSha256"] != new["strictRecordSha256"]
        and a["original"]
        == b["original"]
        == {
            "trial": a["trial"],
            "runId": old["runId"],
            "receiptSha256": old["receiptSha256"],
            "projectionSha256": old["projectionSha256"],
        },
        "different original or repeated exercise",
    )
    fields = (
        "source",
        "diff",
        "generated",
        "claims",
        "decisions",
        "prerequisites",
        "settingsSha256",
        "policySha256",
        "preapprovalSha256",
        "sdkSha256",
        "sdkLockSha256",
        "bundleSha256",
        "standalone",
    )
    require(
        all(canonical(a[k]) == canonical(b[k]) for k in fields)
        and old["projectionSha256"] == new["projectionSha256"]
        and a["input"]["inputs"] == b["input"]["inputs"]
        and a["history"]["sourceId"] == b["history"]["sourceId"]
        and not b["history"]["absentDiagnostics"],
        "changed deterministic artifacts or decisions",
    )
    different = old["elfSha256"] != new["elfSha256"]
    return {
        "format": "proven.extension.comparison.v1",
        "scope": "EXTENSION_ONLY",
        "trial": a["trial"],
        "replay": b["trial"],
        "original": old,
        "reproduction": new,
        "deterministic": {k: identity(a[k]) for k in fields},
        "generated": a["generated"],
        "inputs": a["input"]["inputs"],
        "differentExecutable": different,
        "absentParticipantDiagnostics": a["history"]["absentDiagnostics"],
        "executableDifferenceReview": "REQUIRED" if different else "IDENTICAL",
    }


def compare(args):
    result = pair(
        archived(args.first, args.first_sha256),
        archived(args.second, args.second_sha256),
    )
    direct(args.out.parent, True)
    write(
        args.out,
        {
            **result,
            "originalArchiveSha256": args.first_sha256,
            "replayArchiveSha256": args.second_sha256,
        },
    )
    print("comparisonSha256", sha(args.out), flush=True)
    require(
        not result["differentExecutable"],
        "different ELF retained, independent explanation required",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    for name, pairs in (("fetch", ["ticket"]), ("compare", ["first", "second"])):
        p = actions.add_parser(name, allow_abbrev=False)
        for key in pairs:
            p.add_argument("--" + key, required=True, type=Path)
            p.add_argument("--" + key + "-sha256", required=True)
        if name == "fetch":
            p.add_argument("--trial", required=True)
            p.add_argument("--run", type=int, required=True)
        p.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    (fetch if args.action == "fetch" else compare)(args)


if __name__ == "__main__":
    os.umask(0o077)
    main()
