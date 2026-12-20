"""Seal authenticated T13 worker identities on a reviewed controller. This command never pushes."""

import argparse
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
if not __package__:
    sys.path.insert(0, str(REPO))
    __package__ = "toolchain.trials.extension"

from toolchain import artifacts
from toolchain.ci.admission import git, inventory, object_id
from toolchain.ci.ticket import overlay
from toolchain.trials.channel import (
    TRIAL,
    canonical,
    digest,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.judge.records import checksum, direct, exact, read, sha, tree
from toolchain.trials.judge.run import pins

from . import inputs, records

POLICY = "policy/extension-runs.json"
WORKFLOW = ".github/workflows/extension.yml"
BRANCH = "ci/proven-extension"


def local(path, pin):
    info = read(path / "authenticated.json", checksum(pin))
    meta = inputs.acquisition(info)
    trial = meta["candidate"]["trial"]
    inputs.validate_acquisition(trial, meta)
    return trial, meta


def archive_path(folder):
    return direct(folder / "host/session.tar.zst")


def inspect(args):
    trial, meta = local(args.archive, args.authenticated_sha256)
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch) / "data"
        inputs.unpack(
            archive_path(args.archive), root, args.snapshot, args.run_id, meta
        )
        return inputs.propose(
            root, trial, args.authenticated_sha256, args.snapshot, args.run_id
        )


def schema(doc):
    exact(doc, "format source workflowSha256 judge approval approvalSha256 archives")
    require(
        doc["format"] == "proven.extension.ticket.v1"
        and doc["judge"] == pins()
        and doc["workflowSha256"] == sha(REPO / WORKFLOW)
        and doc["approvalSha256"] == identity(doc["approval"]),
        "unreviewed evaluator, approval or workflow",
    )
    inputs.validate_review(doc["approval"])
    trials = doc["approval"]["trials"]
    require(doc["archives"].keys() == trials.keys(), "wrong worker set")
    for trial, meta in doc["archives"].items():
        inputs.validate_acquisition(trial, meta)
    require(
        len({m["job"] for m in doc["archives"].values()}) == len(trials),
        "same hosted worker",
    )
    public(doc)


def verify(doc):
    schema(doc)
    source = object_id(doc["source"])
    require(
        doc["workflowSha256"]
        == digest(git("cat-file", "blob", source + ":" + WORKFLOW)),
        "changed controller",
    )


def check_commit(control, doc):
    base = object_id(doc["source"])
    parents = git("show", "-s", "--format=%P", object_id(control)).decode().split()
    require(
        1 <= len(parents) <= 2
        and parents[-1] == base
        and git("diff", "--no-renames", "--name-status", base, control)
        == ("A\t" + POLICY + "\n").encode()
        and git("cat-file", "blob", control + ":" + POLICY) == canonical(doc),
        "unreviewed overlay",
    )


def prepare(args):
    source = object_id(args.source)
    require(
        source == git("rev-parse", "HEAD").decode().strip()
        and POLICY not in inventory(source)
        and not git("status", "--porcelain", "--untracked-files=all"),
        "use a clean checkout of the reviewed source",
    )
    parent = object_id(args.previous) if args.previous else source
    direct(args.out.parent, True)
    require(
        not args.out.exists() and not args.out.is_symlink(),
        "expected fresh ticket output",
    )
    approval = read(args.review, args.review_sha256)
    inputs.validate_review(approval)
    require(
        identity(approval) == args.review_sha256
        and len(approval["trials"]) == len(args.archive),
        "approval must be canonical with one archive per role",
    )
    archives = {}
    for folder in args.archive:
        pin = sha(folder / "authenticated.json")
        [trial] = [
            t
            for t, row in approval["trials"].items()
            if row["authenticatedSha256"] == pin
        ]
        row = approval["trials"][trial]
        name, meta = local(folder, pin)
        require(name == trial and trial not in archives, "foreign or repeated worker")
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "data"
            inputs.unpack(
                archive_path(folder), root, row["snapshot"], row["runId"], meta
            )
            records.inspect(root, trial, approval, meta)
        archives[trial] = meta
    doc = {
        "format": "proven.extension.ticket.v1",
        "source": source,
        "workflowSha256": sha(REPO / WORKFLOW),
        "judge": pins(),
        "approval": approval,
        "approvalSha256": args.review_sha256,
        "archives": archives,
    }
    verify(doc)
    tip = overlay(
        source,
        POLICY,
        canonical(doc),
        "ci: verify reviewed extension worker publications",
        parent,
    )
    check_commit(tip, doc)
    ticket = {"control": tip, "sha256": identity(doc), "assignment": doc}
    write_once(args.out, canonical(ticket))
    return {
        "control": tip,
        "trials": sorted(archives),
        "ticketSha256": identity(ticket),
    }


def current():
    commit = git("rev-parse", "HEAD").decode().strip()
    require(
        os.environ.get("GITHUB_REPOSITORY") == artifacts.REPO
        and os.environ["GITHUB_REF"] == "refs/heads/" + BRANCH
        and os.environ["GITHUB_EVENT_NAME"] == "push"
        and os.environ["GITHUB_SHA"] == commit
        and os.environ["GITHUB_ACTOR"]
        == os.environ["GITHUB_TRIGGERING_ACTOR"]
        == "hculap"
        and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
        and os.environ["RUNNER_ENVIRONMENT"] == "github-hosted"
        and os.environ["RUNNER_ARCH"] == "X64"
        and os.uname().machine == "x86_64"
        and not git("status", "--porcelain", "--untracked-files=no"),
        "wrong controller, runner or attempt",
    )
    doc = read(REPO / POLICY)
    verify(doc)
    check_commit(commit, doc)
    return doc


def fetch(doc, trial):
    require(TRIAL.fullmatch(trial) and trial in doc["archives"], "different trial")
    meta = doc["archives"][trial]
    run = artifacts.api(f"runs/{meta['run']}")
    require(
        run["id"] == meta["run"]
        and run["head_sha"] == meta["control"]
        and run["head_branch"] == "ci/proven-studies"
        and run["path"] == ".github/workflows/study.yml"
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == artifacts.REPO
        and run["triggering_actor"]["login"] == run["actor"]["login"] == "hculap"
        and run["run_attempt"] == 1
        and run["event"] == "push",
        "untrusted original workflow",
    )
    jobs = artifacts.api(f"runs/{meta['run']}/attempts/1/jobs?per_page=100")["jobs"]
    [job] = [j for j in jobs if j["name"] == f"session ({trial})"]
    require(
        job["run_id"] == meta["run"]
        and job["head_sha"] == meta["control"]
        and job["id"] == meta["job"]
        and job["run_attempt"] == 1
        and job["status"] == "completed"
        and job["conclusion"] == "success"
        and "ubuntu-24.04" in job["labels"]
        and sum(j["name"] == "registry" and j["conclusion"] == "success" for j in jobs)
        == 1,
        "different worker or missing registry",
    )

    def check():
        require(
            artifacts.lookup(meta["run"], f"trial-{trial}-1") == meta["artifact"],
            "different artifact",
        )

    check()
    target = REPO / "out/incoming-trial"
    artifacts.download(meta["artifact"], target)
    require(
        tree(target) == {"session.tar.zst": meta["archiveSha256"]},
        "different worker archive",
    )
    check()
    write_once(
        REPO / "out/build/evidence/worker.json",
        canonical(
            {
                "trial": trial,
                "input": meta,
                "worker": {
                    k: job[k]
                    for k in (
                        "name",
                        "id",
                        "head_sha",
                        "started_at",
                        "completed_at",
                        "labels",
                        "conclusion",
                    )
                },
            }
        ),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    derive = actions.add_parser("inspect", allow_abbrev=False)
    derive.add_argument("--archive", required=True, type=Path)
    for k in ("authenticated-sha256", "snapshot", "run-id"):
        derive.add_argument("--" + k, required=True)
    create = actions.add_parser("create", allow_abbrev=False)
    for k in ("source", "review-sha256"):
        create.add_argument("--" + k, required=True)
    create.add_argument("--previous")
    for k in ("review", "out"):
        create.add_argument("--" + k, required=True, type=Path)
    create.add_argument("--archive", required=True, type=Path, action="append")
    actions.add_parser("registry", allow_abbrev=False)
    actions.add_parser("fetch", allow_abbrev=False).add_argument(
        "--trial", required=True
    )
    args = parser.parse_args()
    if args.action == "inspect":
        sys.stdout.buffer.write(canonical(inspect(args)))
    elif args.action == "create":
        sys.stdout.buffer.write(canonical(prepare(args)))
    elif args.action == "registry":
        print("trials=" + canonical(sorted(current()["archives"])).decode().strip())
    else:
        fetch(current(), args.trial)


if __name__ == "__main__":
    os.umask(0o077)
    main()
