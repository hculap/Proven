"""Read one supplemental hosted observation. No restoration or release interface."""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.release_controls"

from tests.decision import release_audit
from toolchain import artifacts
from toolchain.adjudication import sources, transport
from toolchain.trials.channel import canonical, identity, require, write_once
from toolchain.trials.judge.records import checksum, direct, read, sha, sub, tree

from . import ticket

JOB = "release-controls"
WORKFLOW = "Non-release decision observations"
ARTIFACT = "non-release-observations-1"
MEMBER = "release-controls.tar.zst"


def selected(number, control, raw):
    run = raw["run"]
    require(
        run["id"] == sources.positive(number)
        and run["head_sha"] == control
        and run["path"] == ticket.FLOW
        and run["name"] == WORKFLOW
        and run["head_branch"] == ticket.BRANCH
        and run["event"] == "push"
        and run["status"] == "completed"
        and run["run_attempt"] == 1
        and run["conclusion"] in ("success", "failure")
        and all(
            run[k]["id"] == 1503483368 and run[k]["full_name"] == artifacts.REPO
            for k in ("repository", "head_repository")
        )
        and all(
            run[k]["id"] == 2321124 and run[k]["login"] == "hculap"
            for k in ("actor", "triggering_actor")
        ),
        "unrelated test branch, attempt, host or actor",
    )
    jobs = raw["jobs"]
    artifacts_page = raw["artifacts"]
    require(
        len(jobs["jobs"]) == jobs["total_count"] == 1
        and len(artifacts_page["artifacts"]) == artifacts_page["total_count"] == 1,
        "ambiguous test job or observation",
    )
    (job,) = jobs["jobs"]
    require(
        job["name"] == JOB
        and job["head_sha"] == control
        and job["head_branch"] == ticket.BRANCH
        and job["workflow_name"] == WORKFLOW
        and job["runner_group_name"] == "GitHub Actions"
        and type(job["runner_group_id"]) is int
        and job["runner_group_id"] == 0
        and job["run_id"] == number
        and job["status"] == "completed"
        and job["conclusion"] == run["conclusion"]
        and job["run_attempt"] == 1
        and job["labels"] == ["ubuntu-24.04"]
        and sources.positive(job["id"])
        and job["html_url"]
        == f"https://github.com/{artifacts.REPO}/actions/runs/{number}/job/{job['id']}",
        "unrelated exercise job",
    )
    steps = {v["name"]: v for v in job["steps"]}
    acquisition = "Acquire authenticated original records"
    exercise = "Observe isolated non-release commands"
    expected = {}
    failed = None
    if job["conclusion"] == "failure":
        if steps[acquisition]["conclusion"] == "failure":
            failed = acquisition
            expected = {acquisition: "failure", exercise: "skipped"}
        else:
            failed = exercise
            expected = {exercise: "failure"}
    require(
        len(steps) == len(job["steps"])
        and steps["Authenticate controller and host"]["number"]
        < steps[acquisition]["number"]
        < steps[exercise]["number"]
        < steps["Seal non-release records"]["number"]
        < steps["Preserve non-release records"]["number"]
        and all(
            v["status"] == "completed" and v["conclusion"] == expected.get(k, "success")
            for k, v in steps.items()
        ),
        "unexpected step disposition or unsealed observations",
    )
    (obj,) = artifacts_page["artifacts"]
    linked = obj["workflow_run"]
    require(
        linked
        == {
            "id": number,
            "head_sha": control,
            "head_branch": ticket.BRANCH,
            "repository_id": 1503483368,
            "head_repository_id": 1503483368,
        }
        and obj["expired"] is False
        and job["started_at"] <= obj["created_at"] <= job["completed_at"],
        "wrong or expired test upload",
    )
    info = {k: obj[k] for k in ("id", "digest", "name", "size_in_bytes")}
    sources.artifact(info, ARTIFACT)
    return {
        "job": job["id"],
        "control": control,
        "run": number,
        "attempt": 1,
        "artifact": info,
        "conclusion": job["conclusion"],
        "failedStep": failed,
        "url": job["html_url"],
        "workflow": ticket.FLOW,
        "ref": "refs/heads/" + ticket.BRANCH,
    }


def observe(number):
    root = f"runs/{sources.positive(number)}"
    return {
        "run": artifacts.api(root),
        "jobs": artifacts.api(root + "/attempts/1/jobs?per_page=100"),
        "artifacts": artifacts.api(root + "/artifacts?per_page=100"),
    }


def collect(selection, number, out):
    ctrl = selection["control"]
    first = observe(number)
    origin = selected(number, ctrl, first)
    write_once(out / "hosted.json", canonical(first))
    info = origin["artifact"]
    require(
        shutil.disk_usage(out).free > info["size_in_bytes"] + 256 * transport.BLOCK,
        "workspace full",
    )
    payload = out / "observation.zip"
    with payload.open("xb") as file:
        subprocess.run(
            ["gh", "api", f"repos/{artifacts.REPO}/actions/artifacts/{info['id']}/zip"],
            stdin=subprocess.DEVNULL,
            stdout=file,
            check=True,
            timeout=1200,
        )
    archive = out / MEMBER
    transport.unzip(payload, info, MEMBER, archive)
    require(
        selected(number, ctrl, observe(number)) == origin, "changed job during transfer"
    )

    def retain(path):
        require(
            path.startswith("observations/")
            and release_audit.archive_member(path.removeprefix("observations/")),
            "unexpected observer material",
        )
        return True

    ledger, files = transport.stream(archive, out, {"observations"}, retain)
    root = out / "observations"
    require(sub(files, "observations/") == tree(root), "mismatched non-release files")
    origin.update(
        archiveSha256=sha(archive),
        manifestSha256=ledger,
        hostedSha256=sha(out / "hosted.json"),
    )
    write_once(out / "origin.json", canonical(origin))
    status = "INCOMPLETE"
    digest = None
    if origin["conclusion"] == "success":
        result = release_audit.summary(root, selection, number)
        digest = identity(result)
        require(
            read(root / "observation.json", digest) == result,
            "changed or unverified control observations",
        )
        status = "MATCH"
    record = {
        "format": "proven.release.controls.capture.v1",
        "purpose": ticket.ONLY,
        "eligible": False,
        "origin": origin,
        "ticketSha256": identity(selection),
        "observationSha256": digest,
        "status": status,
    }
    write_once(out / "capture.json", canonical(record))
    print(status, identity(record), "release eligible false")
    return 0 if status == "MATCH" else 3


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--ticket", type=Path, required=True)
    parser.add_argument("--ticket-sha256", type=checksum, required=True)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    submission = read(args.ticket, args.ticket_sha256)
    doc = submission["assignment"]
    require(
        identity(submission) == args.ticket_sha256
        and submission == ticket.ticket(submission["control"], doc),
        "unapproved observer ticket",
    )
    ticket.clean(doc["source"])
    ticket.check_overlay(submission["control"], doc)
    ticket.validate(doc)
    direct(args.out.parent, True)
    args.out.mkdir(mode=0o700)
    write_once(args.out / "ticket.json", canonical(submission))
    return collect(submission, args.run, args.out)


if __name__ == "__main__":
    sys.exit(main())
