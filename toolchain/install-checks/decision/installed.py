"""Operator-only collection and offline replay of one signed installed observation."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2])]
import ticket
from installed_archive import LIMIT, unpack
from installed_calls import mcp, read, replay, same

from toolchain.artifacts import REPO, api
from toolchain.cli.prepare import direct, require, sha, snapshot

BRANCH = ticket.BRANCH.removeprefix("refs/heads/")
REPOSITORY = 1503483368
OWNER = 2321124
STEPS = {
    2: "Run actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    3: "Verify the reviewed control and record the clean checkout",
    4: "Authenticate published candidate and download public assets",
    5: "Verify signature offline and exercise read-only installation views",
    6: "Preserve raw calls, requests, refusals and partial records",
    7: "Run actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
}


def save(path, doc):
    with path.open("xb") as stream:
        stream.write(mcp.encode(doc) + b"\n")


def readers():
    """Include the imported trusted helpers in the local review record."""
    files = {
        Path(p)
        for module in list(sys.modules.values())
        if (p := getattr(module, "__file__", None)) and p.endswith(".py")
    }
    return {
        p.relative_to(ticket.REPO).as_posix(): sha(p)
        for p in files
        if p.is_relative_to(ticket.REPO)
    }


def approval(path, pin):
    require(ticket.PIN.fullmatch(pin) and sha(path) == pin, "unconfirmed operator ticket")
    record = read(path)
    require(
        set(record) == {"control", "request", "sha256"}
        and ticket.digest(ticket.public(record)) == pin
        and ticket.digest(ticket.public(record["request"])) == record["sha256"],
        "invalid request or ticket bytes",
    )
    ticket.check(record["control"], record["request"])
    return record


def verify(number, job_id, control, metadata):
    run, jobs, objects = metadata["run"], metadata["jobs"], metadata["artifacts"]
    require(
        type(number) is type(job_id) is int
        and min(number, job_id) > 0
        and type(run["id"]) is type(run["run_attempt"]) is int
        and run["id"] == number
        and run["run_attempt"] == 1
        and run["event"] == "push"
        and run["status"] == "completed"
        and run["head_branch"] == BRANCH
        and run["head_sha"] == control
        and run["path"] == ticket.WORKFLOW
        and run["actor"]["login"] == run["triggering_actor"]["login"] == "hculap"
        and run["actor"]["id"] == run["triggering_actor"]["id"] == OWNER
        and all(
            r["id"] == REPOSITORY and r["full_name"] == REPO and r["owner"]["id"] == OWNER
            for r in (run["repository"], run["head_repository"])
        ),
        "unrelated installed workflow, revision, repository, actor or attempt",
    )
    require(
        type(jobs["total_count"]) is type(objects["total_count"]) is int
        and jobs["total_count"]
        == len(jobs["jobs"])
        == objects["total_count"]
        == len(objects["artifacts"])
        == 1,
        "missing or ambiguous job or artifact",
    )
    job = jobs["jobs"][0]
    require(
        type(job["id"]) is type(job["run_id"]) is type(job["run_attempt"]) is int
        and job["id"] == job_id
        and job["run_id"] == number
        and job["head_sha"] == control
        and job["head_branch"] == BRANCH
        and job["run_attempt"] == 1
        and job["status"] == "completed"
        and job["conclusion"] == run["conclusion"] in ("success", "failure")
        and job["labels"] == ["ubuntu-24.04"]
        and job["runner_group_name"] == "GitHub Actions"
        and job["name"] == "installed"
        and job["workflow_name"] == run["name"] == "Installed SDK checker controls",
        "wrong installed job, outcome or runner",
    )
    steps = {s["number"]: s for s in job["steps"]}
    require(
        len(steps) == len(job["steps"])
        and steps.keys() >= STEPS.keys()
        and all(type(k) is int and k > 0 for k in steps),
        "missing or ambiguous installed steps",
    )
    # An early failed preflight or transfer can still upload useful raw evidence.
    # None of these failure paths are eligible for a positive replay.
    expected = ["success"] * 3
    if job["conclusion"] == "failure":
        failed = [k for k in (3, 4, 5) if steps[k]["conclusion"] == "failure"]
        require(len(failed) == 1, "failed outside an installed control step")
        expected[failed[0] - 3 :] = ["failure"] + ["skipped"] * (5 - failed[0])
    require(
        all(steps[k]["name"] == name for k, name in STEPS.items())
        and all(
            s["status"] == "completed"
            and s["conclusion"] == (expected[k - 3] if k in (3, 4, 5) else "success")
            for k, s in steps.items()
        ),
        "inconsistent installed phase results or artifact not preserved",
    )
    artifact = objects["artifacts"][0]
    same(
        artifact["workflow_run"],
        {
            "id": number,
            "head_branch": BRANCH,
            "head_sha": control,
            "repository_id": REPOSITORY,
            "head_repository_id": REPOSITORY,
        },
        "artifact belongs to a different run",
    )
    require(
        artifact["name"] == "installed-controls-1"
        and artifact["expired"] is False
        and type(artifact["id"]) is int
        and artifact["id"] > 0
        and type(artifact["size_in_bytes"]) is int
        and 0 < artifact["size_in_bytes"] <= LIMIT
        and re.fullmatch("sha256:[a-f0-9]{64}", artifact["digest"])
        and job["started_at"] <= artifact["created_at"] <= job["completed_at"],
        "missing, stale or unrelated installed artifact",
    )
    return job, artifact


def download(path, artifact):
    url = f"repos/{REPO}/actions/artifacts/{artifact['id']}/zip"
    remaining = artifact["size_in_bytes"]
    with (
        path.open("xb") as output,
        subprocess.Popen(
            ["gh", "api", url],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
        ) as proc,
    ):
        try:
            while block := proc.stdout.read(1 << 20):
                remaining -= len(block)
                require(remaining >= 0, "oversize GitHub transfer")
                output.write(block)
            require(remaining == 0 and proc.wait() == 0, "incomplete GitHub transfer")
        finally:
            if proc.poll() is None:
                proc.kill()


def acquire(args, control):
    collect = args.mode == "collect"
    source = args.out if collect else direct(args.capture, True)
    meta = source / "observed.json"
    path = source / "original.zip"
    if collect:
        require(os.environ.get("GH_HOST", "github.com") == "github.com", "unexpected GitHub host")
        uri = f"runs/{args.run}"
        save(
            meta,
            {
                "run": api(uri),
                "jobs": api(uri + "/attempts/1/jobs?per_page=100"),
                "artifacts": api(uri + "/artifacts?per_page=100"),
            },
        )
    raw = direct(meta).read_bytes()
    pin = ticket.digest(raw)
    if not collect:
        require(pin == args.metadata_sha256, "unconfirmed archived GitHub metadata")
    metadata = mcp.parse(raw)
    job, artifact = verify(args.run, args.job, control, metadata)
    if collect:
        download(path, artifact)
        current = api(f"artifacts/{artifact['id']}")
        require(
            all(
                artifact[k] == current[k]
                for k in ("name", "id", "expired", "digest", "workflow_run", "size_in_bytes")
            ),
            "installed artifact changed during transfer",
        )
        after = api(uri)
        verify(args.run, args.job, control, metadata | {"run": after})
    else:
        require(artifact["digest"] == "sha256:" + args.zip_sha256, "wrong external ZIP digest")
    return meta, pin, path, job, artifact


def worker(evidence, job):
    fetch = read(evidence / "worker.json")
    guest = read(evidence / "summary.json")["worker"]
    # Separate calls to hosted() timestamp the fetch and observation steps.
    same(guest, fetch | {"timeNs": guest["timeNs"]}, "worker identity changed")
    require(
        guest["kernel"][0] == "Linux"
        and guest["kernel"][-1] == "x86_64"
        and guest["image"][0] == "ubuntu24"
        and guest["job"] == "installed"
        and guest["controller"] == job["head_sha"]
        and guest["runId"] == f"gh-{job['run_id']}-1"
        and fetch["timeNs"] < guest["timeNs"],
        "wrong installed worker",
    )
    steps = {s["number"]: s for s in job["steps"]}
    for k, sample in ((4, fetch), (5, guest)):
        start, end = [
            int(datetime.fromisoformat(steps[k][key]).timestamp())
            for key in ("started_at", "completed_at")
        ]
        require(
            start * 10**9 <= sample["timeNs"] < (end + 1) * 10**9, "worker outside its GitHub step"
        )


def observe(args):
    tools = readers()
    record = approval(args.ticket, args.ticket_sha256)
    meta, pin, path, job, artifact = acquire(args, record["control"])
    doc = record["request"]
    with tempfile.TemporaryDirectory(prefix="proven-installed-") as tmp:
        root = Path(tmp).absolute()
        index, counts, archive = unpack(path, artifact, root)
        custody = {
            "run": args.run,
            "job": args.job,
            "attempt": 1,
            "control": record["control"],
            "source": doc["source"],
            "ticketSha256": record["sha256"],
            "sdkSha256": doc["sdkSha256"],
            "workflowSha256": doc["workflowSha256"],
            "metadataSha256": pin,
            "artifact": artifact["id"],
            "byteCount": artifact["size_in_bytes"],
            "zipSha256": artifact["digest"][7:],
            "conclusion": job["conclusion"],
            **archive,
        }
        save(args.out / "custody.json", custody)
        save(args.out / "inventory.json", counts)
        (args.out / "raw").mkdir(mode=0o700)
        with (args.out / "raw/checksums.txt").open("xb") as manifest:
            manifest.write((root / "checksums.txt").read_bytes())
        require(job["conclusion"] == "success", "failed installed worker retained for diagnosis")
        worker(root / "evidence", job)
        result = replay(root, index, doc, custody)
        require(
            approval(args.ticket, args.ticket_sha256) == record
            and sha(meta) == custody["metadataSha256"]
            and sha(path) == custody["zipSha256"]
            and readers() == tools,
            "original inputs changed during replay",
        )
        save(args.out / "replay.json", result)
    return {
        "format": "proven.installed-replay.v1",
        "mode": args.mode,
        "scope": "installed starter + default read-only MCP",
        "status": "OBSERVED",
        "run": args.run,
        "job": args.job,
        "ticketRecordSha256": args.ticket_sha256,
        "metadataSha256": custody["metadataSha256"],
        "zipSha256": custody["zipSha256"],
        "custodySha256": sha(args.out / "custody.json"),
        "replaySha256": sha(args.out / "replay.json"),
        "observed": result["observed"],
        "requests": result["requests"],
        "dispositions": result["dispositions"],
        "tools": tools,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("collect", "replay"):
        command = modes.add_parser(mode, allow_abbrev=False)
        for field in ("run", "job"):
            command.add_argument("--" + field, type=int, required=True)
        command.add_argument("--ticket", type=Path, required=True)
        command.add_argument("--ticket-sha256", required=True)
        command.add_argument("--out", type=Path, required=True)
        if mode == "replay":
            command.add_argument("--capture", type=Path, required=True)
            command.add_argument("--metadata-sha256", required=True)
            command.add_argument("--zip-sha256", required=True)
    args = parser.parse_args()
    require(
        args.run > 0
        and args.job > 0
        and args.out == args.out.resolve()
        and args.out.is_absolute()
        and (args.mode == "collect" or not args.out.is_relative_to(direct(args.capture, True))),
        "use an absolute fresh output outside the original capture",
    )
    direct(args.out.parent, True)
    args.out.mkdir(mode=0o700)
    try:
        result = observe(args)
        save(args.out / "installed.json", result)
    except Exception as error:
        save(
            args.out / "refusal.json",
            {
                "status": "UNVERIFIED",
                "error": type(error).__name__,
                "run": args.run,
                "job": args.job,
            },
        )
        raise
    finally:
        records = snapshot(args.out)
        with (args.out / "pins.sha256").open("xb") as file:
            file.write(b"".join(f"{h}  {p}\n".encode() for p, h in sorted(records.items())))
    result["pinsSha256"] = sha(args.out / "pins.sha256")
    print(mcp.encode(result).decode())


if __name__ == "__main__":
    os.umask(0o077)
    main()
