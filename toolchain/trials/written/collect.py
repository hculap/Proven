"""Authenticated, read-only acquisition of one sealed assessment queue."""

import argparse
import io
import os
import re
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[3]))
    __package__ = "toolchain.trials.written"

from toolchain import artifacts
from toolchain.trials.channel import canonical, identity, write_once
from toolchain.trials.judge.records import checksum, decode, digest, read, require, sha

from . import outputs
from .queue import BRANCH, ERRORS, WORKFLOW, authenticate, private, source_check

LIMIT = 128 * 1024


def acquisition(number, ticket):
    require(type(number) is int and number > 0, "invalid run")
    root = f"runs/{number}"
    row = artifacts.api(root)
    require(
        row["id"] == number
        and row["head_sha"] == ticket["control"]
        and row["path"] == WORKFLOW
        and row["head_branch"] == BRANCH
        and row["repository"]["full_name"]
        == row["head_repository"]["full_name"]
        == artifacts.REPO
        and row["repository"]["id"] == row["head_repository"]["id"] == 1503483368
        and row["event"] == "push"
        and row["actor"]["login"] == row["triggering_actor"]["login"] == "hculap"
        and row["actor"]["id"] == row["triggering_actor"]["id"] == 2321124
        and row["run_attempt"] == 1
        and row["status"] == "completed"
        and row["conclusion"] in ("success", "failure"),
        "untrusted, retried or incomplete assessment",
    )
    job_page = artifacts.api(root + "/attempts/1/jobs?per_page=100")
    jobs = {j["name"]: j for j in job_page["jobs"]}
    require(
        len(jobs) == len(job_page["jobs"]) == job_page["total_count"]
        and jobs.keys() == {"registry", *(f"judge ({t})" for t in ticket["requests"])}
        and jobs["registry"]["conclusion"] == "success",
        "unexpected job roster",
    )
    for j in jobs.values():
        require(
            j["run_id"] == number
            and j["run_attempt"] == 1
            and j["head_sha"] == ticket["control"]
            and j["status"] == "completed"
            and j["conclusion"] in ("success", "failure")
            and j["labels"] == ["ubuntu-24.04"],
            "untrusted worker",
        )
    require(
        (row["conclusion"] == "success")
        == all(j["conclusion"] == "success" for j in jobs.values()),
        "inconsistent run conclusion",
    )
    page = artifacts.api(root + "/artifacts?per_page=100")
    by_name = {r["name"]: r for r in page["artifacts"]}
    require(
        len(by_name) == len(page["artifacts"]) == page["total_count"]
        and by_name.keys() <= {f"written-{t}-1" for t in ticket["requests"]},
        "unexpected or duplicate worker artifact",
    )
    receipt = {
        k: row[k]
        for k in (
            "id",
            "head_sha",
            "path",
            "head_branch",
            "run_attempt",
            "conclusion",
            "event",
            "html_url",
            "created_at",
            "updated_at",
        )
    }
    receipt.update(
        repository=artifacts.REPO, actor="hculap", registry=jobs["registry"]["id"]
    )
    return receipt, jobs, by_name


def worker_bytes(raw, info):
    require(
        len(raw) == info["size_in_bytes"] <= LIMIT
        and "sha256:" + digest(raw) == info["digest"],
        "unauthenticated artifact",
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        (item,) = archive.infolist()
        require(
            item.orig_filename == "worker.json"
            and not item.is_dir()
            and not item.flag_bits & 1
            and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
            and item.file_size <= LIMIT,
            "unexpected worker member",
        )
        payload = archive.read(item)
    rec = decode(payload)
    require(
        len(payload) == item.file_size and canonical(rec) == payload,
        "noncanonical worker receipt",
    )
    return rec


def fetch(info, number, control):
    origin = info["workflow_run"]
    require(
        origin["id"] == number
        and origin["head_sha"] == control
        and origin["head_branch"] == BRANCH
        and origin["repository_id"] == origin["head_repository_id"] == 1503483368
        and info["expired"] is False
        and type(info["id"]) is int
        and info["id"] > 0
        and re.fullmatch("sha256:[a-f0-9]{64}", info["digest"])
        and 0 < info["size_in_bytes"] <= LIMIT,
        "unrelated or expired worker artifact",
    )
    url = f"repos/{artifacts.REPO}/actions/artifacts/{info['id']}/zip"
    raw = subprocess.check_output(["gh", "api", url], stdin=subprocess.DEVNULL)
    return raw, worker_bytes(raw, info)


def link(root, relative):
    return {"path": relative, "sha256": sha(root / relative)}


def collect(root, ticket, queue, trial, run, job, info):
    cfg = ticket["requests"][trial]
    name = cfg["task"] + "-" + cfg["arm"]
    folder = root / name
    folder.mkdir(mode=0o700)
    files = queue["trials"][trial]["files"]
    raw, rec = fetch(info, run["id"], ticket["control"])
    outputs.verify(rec, trial, ticket, run["id"])
    steps = {s["name"]: s["conclusion"] for s in job["steps"]}
    expected = "success" if rec["status"] == "PASS" else "failure"
    require(
        steps["Assess sealed evidence offline"] == job["conclusion"] == expected
        and steps["Preserve bounded worker receipt"] == "success",
        "different worker or job status",
    )
    write_once(folder / "worker.zip", raw)
    write_once(folder / "worker.json", canonical(rec))
    write_once(folder / "judge.json", canonical(cfg))
    for path, text in files.items():
        write_once(folder / "sealed" / path, text.encode())
    refs = {"oracle": None, "support": {}}

    def ref(p):
        return link(root, name + "/" + p)

    if rec["files"] is not None:
        for path, text in rec["files"].items():
            write_once(folder / "judge" / path, text.encode())
        checked = outputs.transcript(
            folder / "judge",
            cfg,
            files,
            rec["process"]["exit"],
            rec["runtime"]["pythonSha256"],
        )
        require(checked == rec["files"], "incomplete observation")
        refs["oracle"] = {
            "request": ref("judge.json"),
            "result": ref("judge/result.json"),
            "plan": ref("sealed/conduct.json"),
            "bundle": ref("sealed/evidence/index.json"),
            "reference": None,
        }
    auth = {
        "format": "proven.written.acquisition.v1",
        "trial": trial,
        "task": cfg["task"],
        "arm": cfg["arm"],
        "ticketSha256": identity(ticket),
        "queueSha256": ticket["queueSha256"],
        "requestSha256": identity(cfg),
        "sdkSha256": ticket["sdkSha256"],
        "sdkLockSha256": ticket["sdkLockSha256"],
        "status": rec["status"],
        "workerSha256": identity(rec),
        "run": run,
        "job": {
            k: job[k]
            for k in (
                "name",
                "id",
                "labels",
                "runner_name",
                "runner_id",
                "head_sha",
                "started_at",
                "completed_at",
                "html_url",
                "conclusion",
                "steps",
            )
        },
        "artifact": {
            k: info[k] for k in ("name", "id", "size_in_bytes", "digest", "created_at")
        },
    }
    write_once(folder / "authenticated.json", canonical(auth))
    refs["support"] = {
        "worker": ref("authenticated.json"),
        "receipt": ref("worker.json"),
    }
    if not refs["oracle"]:
        refs["support"]["testLog"] = ref("worker.json")
    write_once(folder / "refs.json", canonical(refs))
    return {"cell": name, "status": rec["status"], "refs": ref("refs.json")}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--ticket", type=Path, required=True)
    parser.add_argument("--ticket-sha256", type=checksum, required=True)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    private(args.out)
    expected = read(args.ticket, args.ticket_sha256)
    require(identity(expected) == args.ticket_sha256, "wrong ticket encoding")
    ticket, queue, _ = authenticate(expected["control"])
    require(identity(ticket) == args.ticket_sha256, "wrong queue or ticket")
    source_check(ticket["source"])
    run, jobs, items = acquisition(args.run, ticket)
    args.out.mkdir(mode=0o700)
    write_once(args.out / "ticket.json", canonical(ticket))
    observations = {}
    for trial in ticket["requests"]:
        job = jobs[f"judge ({trial})"]
        try:
            item = items[f"written-{trial}-1"]
            row = collect(args.out, ticket, queue, trial, run, job, item)
        except (*ERRORS, zipfile.BadZipFile) as error:
            row = {
                "status": "UNAUTHENTICATED",
                "job": job["id"],
                "error": type(error).__name__,
            }
        observations[trial] = row
    report = {
        "format": "proven.written.collection.v1",
        "ticketSha256": identity(ticket),
        "run": run,
        "trials": observations,
    }
    write_once(args.out / "collection.json", canonical(report))
    print(
        "collection",
        identity(report),
        *(row["status"] for row in observations.values()),
    )
    return 0 if all(row["status"] == "PASS" for row in observations.values()) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ERRORS as error:
        sys.exit("written collection refused (" + type(error).__name__ + ")")
