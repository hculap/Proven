"""Authenticate one prepared action group. Leave the raw archive inert.

A collector receipt binds an independently selected GitHub job and byte
stream. It gives no approval of the command outcomes in that stream.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.artifacts import REPO as NAME
from toolchain.artifacts import api, digest, require

BRANCH = "feat/proven-native"
FLOW = ".github/workflows/decision-controls.yml"
PROJECT = 1503483368
SELECT = re.compile(
    r"(cli-(inputs|proof|dev|actions|decision|late)|(legacy|modern)-(observations|writes|late))"
)
TEST = "Observe live checker decisions, isolated faults and restoration"
SAVE = "Keep every observed outcome including errors"
LIMIT = 1024**3


def encode(data):
    return (
        json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).encode()


def unique(rows, key, value):
    picked = [row for row in rows if row[key] == value]
    require(len(picked) == 1, "missing or duplicate " + str(value))
    return picked[0]


def verify(number, revision, group, run, jobs, objects):
    require(
        type(number) is int
        and number > 0
        and re.fullmatch(r"[a-f0-9]{40}", revision)
        and SELECT.fullmatch(group),
        "invalid coordinates",
    )
    require(
        run["id"] == number
        and run["head_sha"] == revision
        and run["run_attempt"] == 1
        and run["head_branch"] == BRANCH
        and run["event"] == "push"
        and run["path"] == FLOW
        and run["actor"]["login"] == run["triggering_actor"]["login"] == "hculap"
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == NAME
        and run["repository"]["id"] == run["head_repository"]["id"] == PROJECT,
        "unrelated workflow, owner, event or attempt",
    )
    require(
        len(jobs["jobs"]) == jobs["total_count"]
        and len(objects["artifacts"]) == objects["total_count"],
        "incomplete listing",
    )
    job = unique(jobs["jobs"], "name", f"decisions ({group})")
    require(
        job["run_id"] == number
        and job["head_sha"] == revision
        and job["head_branch"] == BRANCH
        and job["run_attempt"] == 1
        and job["labels"] == ["ubuntu-24.04"]
        and job["status"] == "completed"
        and job["conclusion"] in ("success", "failure")
        and job["workflow_name"] == run["name"]
        and job["id"] > 0,
        "wrong or incomplete hosted job",
    )
    action = unique(job["steps"], "name", TEST)
    save = unique(job["steps"], "name", SAVE)
    require(
        action["conclusion"] == job["conclusion"]
        and action["status"] == "completed"
        and save["conclusion"] == "success"
        and action["number"] < save["number"]
        and all(
            step["conclusion"] == "success" or step == action for step in job["steps"]
        ),
        "failure outside observation or absent controls",
    )
    archive = unique(objects["artifacts"], "name", f"decision-{group}-1")
    require(
        archive["workflow_run"]
        == {
            "id": number,
            "head_branch": BRANCH,
            "head_sha": revision,
            "repository_id": PROJECT,
            "head_repository_id": PROJECT,
        }
        and archive["expired"] is False
        and 0 < archive["size_in_bytes"] <= LIMIT
        and re.fullmatch(r"sha256:[a-f0-9]{64}", archive["digest"])
        and job["started_at"] <= archive["created_at"] <= job["completed_at"]
        and type(archive["id"]) is int
        and archive["id"] > 0,
        "artifact not bound to selected job",
    )
    return job, archive


def check_zip(path, record, target):
    require(
        path.is_file()
        and not path.is_symlink()
        and path.stat().st_size == record["size_in_bytes"]
        and "sha256:" + digest(path) == record["digest"],
        "unmatched ZIP digest",
    )
    with zipfile.ZipFile(path) as zipped:
        require(len(zipped.infolist()) == 1, "unexpected ZIP roster")
        item = zipped.infolist()[0]
        require(
            item.filename == item.orig_filename == "decision.tar.zst"
            and not item.is_dir()
            and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
            and not (item.flag_bits & 1)
            and 0 < item.file_size <= LIMIT,
            "non-file or substituted payload",
        )
        if target.exists():
            require(
                not target.is_symlink()
                and target.is_file()
                and target.stat().st_size == item.file_size,
                "invalid retained copy",
            )
            with zipped.open(item) as inner:
                require(
                    hashlib.file_digest(inner, "sha256").hexdigest() == digest(target),
                    "original payload differs from the retained copy",
                )
        else:
            with zipped.open(item) as inner, target.open("xb") as dest:
                shutil.copyfileobj(inner, dest, length=1024**2)
            require(target.stat().st_size == item.file_size, "truncated inner payload")
    return digest(target)


def collect(number, revision, group, out):
    require(
        out.is_absolute() and out == out.resolve() and not out.exists(),
        "use a new absolute destination",
    )
    require(
        re.fullmatch(r"[a-f0-9]{40}", revision) and SELECT.fullmatch(group),
        "bad selection",
    )
    path = f"runs/{number}"
    meta = {
        "run": api(path),
        "jobs": api(path + "/jobs?per_page=100"),
        "artifacts": api(path + "/artifacts?per_page=100"),
    }
    job, record = verify(
        number, revision, group, meta["run"], meta["jobs"], meta["artifacts"]
    )
    out.mkdir(mode=0o700)
    (out / "observed.json").write_bytes(encode(meta))
    controls = subprocess.check_output(
        ["git", "-C", str(REPO), "--no-replace-objects", "show", revision + ":" + FLOW]
    )
    with tempfile.TemporaryDirectory(dir=out) as folder:
        path = Path(folder) / "source.zip"
        with path.open("xb") as file:
            subprocess.run(
                ["gh", "api", f"repos/{NAME}/actions/artifacts/{record['id']}/zip"],
                stdout=file,
                check=True,
            )
        pin = check_zip(path, record, out / "decision.tar.zst")
    # Reject a rerun or substitution even if the request raced the transfer.
    current = api("artifacts/" + str(record["id"]))
    require(
        all(
            current[k] == record[k]
            for k in (
                "name",
                "id",
                "expired",
                "digest",
                "workflow_run",
                "size_in_bytes",
            )
        )
        and api(f"runs/{number}")["run_attempt"] == 1,
        "artifact or workflow changed",
    )
    result = {
        "format": "proven.decision.capture.v1",
        "scope": "HOSTED_GROUP_BYTES_ONLY",
        "source": revision,
        "workflowSha256": hashlib.sha256(controls).hexdigest(),
        "runId": f"gh-{number}-1",
        "job": job["id"],
        "conclusion": job["conclusion"],
        "group": group,
        "artifact": record["id"],
        "zipSha256": record["digest"][7:],
        "archiveSha256": pin,
        "observationSha256": digest(out / "observed.json"),
    }
    (out / "capture.json").write_bytes(encode(result))
    return result


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--run", type=int, required=True)
    cli.add_argument("--revision", required=True)
    cli.add_argument("--group", required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    observed = collect(args.run, args.revision, args.group, args.out)
    print(encode(observed).decode(), end="")
    print("Capture digest", digest(args.out / "capture.json"))
    sys.exit(0 if observed["conclusion"] == "success" else 1)
