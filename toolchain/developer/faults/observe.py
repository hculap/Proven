"""Authenticate a hosted AG05 diagnostic-control packet. Never execute archive members."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import worker
from worker import control

from toolchain.ci.admission import git, inventory, object_id
from toolchain.developer import collect as c
from toolchain.trials.channel import require

STEPS = (
    "Set up job",
    c.CHECKOUT,
    *c.SIGNED_STEPS[:3],
    "Check rejection and intact controls",
    *c.SIGNED_STEPS[4:],
    "Post " + c.CHECKOUT,
    "Complete job",
)


def source(args):
    control_id = object_id(args.control)
    src = object_id(args.source)
    require(
        object_id(git("rev-parse", "HEAD").decode().strip()) == src
        and not git("status", "--porcelain", "--untracked-files=all"),
        "use a clean checkout of the reviewed observer",
    )
    raw = git("cat-file", "blob", control_id + ":" + control.POLICY)
    doc = c.decode(raw)
    require(
        c.digest(raw) == c.pin(args.request_sha256)
        and doc["source"] == src
        and doc["sdkSha256"] == c.pin(args.sdk_sha256)
        and doc["workflowSha256"] == c.pin(args.workflow_sha256),
        "unexpected source, workflow or SDK",
    )
    parents = control.check(control_id, doc)
    c.compare_signed(inventory(src), inventory(doc["sdk"]["identity"]["revision"]))
    return doc, parents, inventory(control_id)


def steps(job):
    history = job["steps"]
    require(tuple(step["name"] for step in history) == STEPS, "unexpected step roster")
    failed = []
    previous = 0
    for step in history:
        state = step["conclusion"]
        require(
            type(step["number"]) is int
            and previous < step["number"]
            and step["status"] == "completed"
            and state in ("success", "failure", "skipped")
            and (state != "skipped" or failed),
            "unordered or incomplete steps",
        )
        previous = step["number"]
        if state != "skipped":
            require(
                c.instant(job["started_at"])
                <= c.instant(step["started_at"])
                <= c.instant(step["completed_at"])
                <= c.instant(job["completed_at"]),
                "inconsistent step clock",
            )
        if state == "failure":
            failed.append(step["name"])
    require(
        all(history[i]["conclusion"] == "success" for i in (0, 1, -3))
        and job["conclusion"] == ("failure" if failed else "success"),
        "missing worker, artifact or genuine step outcome",
    )
    return failed


def hosted(args, meta, parents):
    run, commit = meta["run"], meta["commit"]
    branch = control.REF.removeprefix("refs/heads/")
    require(
        run["id"] == args.run
        and run["run_attempt"] == 1
        and run["head_sha"] == run["head_commit"]["id"] == commit["sha"] == args.control
        and commit["tree"]["sha"]
        == git("rev-parse", args.control + "^{tree}").decode().strip()
        and [row["sha"] for row in commit["parents"]] == parents
        and run["event"] == "push"
        and run["path"] == control.WORKFLOW
        and run["head_branch"] == branch
        and run["status"] == "completed"
        and run["conclusion"] in ("success", "failure")
        and all(
            run[k]["full_name"] == c.REPOSITORY
            and run[k]["id"] == c.REPO_ID
            and run[k]["owner"]["id"] == c.OWNER_ID
            for k in ("repository", "head_repository")
        )
        and all(
            run[k]["login"] == "hculap" and run[k]["id"] == c.OWNER_ID
            for k in ("actor", "triggering_actor")
        ),
        "foreign campaign, source, actor or attempt",
    )
    jobs = c.rows(meta["jobs"], "jobs")
    require(
        jobs.keys() == {f"controls ({lane})" for lane in control.SUITES}
        and all(
            j["run_id"] == args.run
            and j["run_attempt"] == 1
            and j["head_sha"] == args.control
            and j["head_branch"] == branch
            and j["labels"] == ["ubuntu-24.04"]
            and j["runner_group_name"] == "GitHub Actions"
            and j["status"] == "completed"
            and j["conclusion"] in ("success", "failure", "cancelled")
            for j in jobs.values()
        )
        and (run["conclusion"] == "success")
        == all(j["conclusion"] == "success" for j in jobs.values()),
        "incomplete or different job roster",
    )
    job = jobs[f"controls ({args.lane})"]
    require(job == meta["job"] and job["id"] == args.job, "wrong selected job")
    failures = steps(job)
    artifacts = c.rows(meta["artifacts"], "artifacts")
    names = {f"developer-faults-{lane}-1" for lane in control.SUITES}
    name = f"developer-faults-{args.lane}-1"
    require(
        artifacts.keys() <= names
        and name in artifacts
        and (run["conclusion"] != "success" or artifacts.keys() == names),
        "artifact roster",
    )
    item = artifacts[name]
    link = item["workflow_run"]
    require(
        link["id"] == args.run
        and link["head_sha"] == args.control
        and link["head_branch"] == branch
        and link["head_repository_id"] == link["repository_id"] == c.REPO_ID
        and item["expired"] is False
        and item["digest"].startswith("sha256:")
        and c.pin(item["digest"][7:])
        and type(item["size_in_bytes"]) is int
        and 0 < item["size_in_bytes"] <= c.MAX_ZIP,
        "foreign, expired, oversized or unbound archive",
    )
    return {
        "run": args.run,
        "job": args.job,
        "lane": args.lane,
        "attempt": 1,
        "jobConclusion": job["conclusion"],
        "runConclusion": run["conclusion"],
        "failures": failures,
        "artifact": {k: item[k] for k in ("name", "id", "digest", "size_in_bytes")},
    }


def replay(root, files, args, doc, inputs):
    evidence = root / "developer/evidence"
    state = root / "developer/state"
    require(
        all(
            name.startswith(("developer/evidence/", "developer/state/guest/my-api/"))
            for name in files
        )
        and files["developer/evidence/inputs.sha256"] == inputs
        and files["developer/evidence/request.json"] == args.request_sha256,
        "unexpected record, changed control inputs or partial source list",
    )
    worker.audited(evidence, doc)
    subject = c.read(evidence / "worker.json")
    require(
        subject["runId"] == f"gh-{args.run}-1"
        and subject["controller"] == args.control
        and subject["job"] == "controls"
        and subject["suite"] == args.lane,
        "wrong measurement owner",
    )
    for phase in ("guest", "audit"):
        action = c.read(evidence / phase / "process.json")
        require(
            action["exit"] == 0
            and action["elapsedNs"] == action["endNs"] - action["startNs"] > 0
            and all(
                c.sha(evidence / phase / k) == action[k + "Sha256"]
                for k in ("stdout", "stderr")
            ),
            "different measurement or output",
        )
    proof = subprocess.run(
        worker.audit_argv(evidence, state, args.lane),
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "TZ": "UTC"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=600,
    )
    require(
        proof.stdout == (evidence / "audit/stdout").read_bytes()
        and proof.stderr == (evidence / "audit/stderr").read_bytes()
        and type(c.decode(proof.stdout)) is dict,
        "offline audit differs from guest observation",
    )
    worker.matrix(c.decode(proof.stdout), args.lane, doc["sdk"])
    return {
        "auditSha256": c.digest(proof.stdout),
        "observationSha256": c.sha(evidence / "result/observation.json"),
        "workerSha256": c.sha(evidence / "worker.json"),
    }


def acquire(args):
    root = args.out
    require(
        root.resolve() == root
        and root.is_absolute()
        and not root.is_symlink()
        and args.job > 0
        and args.run > 0,
        "use a fresh absolute output and positive IDs",
    )
    doc, parents, tracked = source(args)
    root.mkdir(mode=0o700, parents=True)
    before = c.snapshot(args, root / "metadata")
    host = hosted(args, before, parents)
    info = host["artifact"]
    archive = root / (info["name"] + ".zip")
    c.free(root, info["size_in_bytes"])
    c.api(f"actions/artifacts/{info['id']}/zip", archive, info["size_in_bytes"])
    inner = root / "developer.tar.zst"
    pin = c.unzip(archive, info, inner)
    checked = root / "checked"
    files, summary = c.unpack(inner, checked, args.lane)
    _, inputs = c.source_bytes(tracked)
    require(
        files.get("developer/evidence/inputs.sha256") == inputs, "wrong tracked inputs"
    )
    after = c.snapshot(args, root / "after")
    require(
        hosted(args, after, parents) == host
        and before["job"] == after["job"]
        and before["jobs"] == after["jobs"]
        and before["run"]["check_suite_id"] == after["run"]["check_suite_id"],
        "changed job, attempt or artifact across acquisition",
    )
    receipt = {
        "format": "proven.developer.fault-observation.v1",
        "releaseCredit": False,
        "control": args.control,
        "source": args.source,
        "sdkSha256": args.sdk_sha256,
        "workflowSha256": args.workflow_sha256,
        "requestSha256": args.request_sha256,
        "sourcesSha256": inputs,
        "archiveSha256": pin,
        **host,
        **summary,
        "metadataSha256": {
            str(path.relative_to(root)): c.sha(path)
            for d in ("metadata", "after")
            for path in (root / d).glob("*.json")
        },
        "replay": None,
    }
    if host["jobConclusion"] == "success":
        receipt["replay"] = replay(checked, files, args, doc, inputs)
    print(c.store(root / "authenticated.json", control.public(receipt)))
    return 0 if receipt["replay"] and host["runConclusion"] == "success" else 5


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for k in ("run", "job"):
        parser.add_argument("--" + k, type=int, required=True)
    parser.add_argument("--lane", choices=control.SUITES, required=True)
    for k in ("source", "control", "request-sha256", "workflow-sha256", "sdk-sha256"):
        parser.add_argument("--" + k, required=True)
    parser.add_argument("--out", type=Path, required=True)
    return acquire(parser.parse_args())


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
