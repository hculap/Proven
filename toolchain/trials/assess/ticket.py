"""Pin reviewed, closed application submissions to a one-file assessment control commit."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))

from toolchain.ci.admission import git, inventory, object_id
from toolchain.ci.ticket import overlay
from toolchain.trials.channel import (
    PIN,
    TRIAL,
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.judge.records import decode as parse
from toolchain.trials.judge.records import direct, exact, tree
from toolchain.trials.judge.run import pins

POLICY = "policy/assessment-runs.json"
WORKFLOW = ".github/workflows/assess.yml"
BRANCH = "ci/proven-assess"
MAX_ENVELOPE = 64 << 20
MAX_MEMBER = 8 << 20


def checked(folder, expected, config):
    """Run only the independent package reader from the reviewed checkout."""
    direct(folder, True)
    direct(config)
    require(PIN.fullmatch(expected), "unbound operator plan")
    call = [
        sys.executable,
        "-IBS",
        HERE / "check.py",
        folder,
        expected,
        config,
    ]
    return decode(
        subprocess.check_output(
            call,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            stdin=subprocess.DEVNULL,
            timeout=120,
        )
    )


def blob(name):
    parts = name.split("/")
    require(
        len(parts) <= 32
        and all(
            re.fullmatch(r"[a-zA-Z0-9._+-]{1,180}", part) and part not in {"..", "."}
            for part in parts
        ),
        "unsafe package path",
    )
    return name


def snapshot(folder, measured, records):
    mapping = tree(folder)
    require(0 < len(mapping) <= 4000, "package size")
    for name in mapping:
        path = direct(folder / blob(name))
        require(path.stat().st_size <= MAX_MEMBER, "oversized package member")
        value = path.read_bytes()
        require(digest(value) == mapping[name], "unstable package")
        records[mapping[name]] = value.decode("utf8")
    config = direct(measured).read_bytes()
    records[digest(config)] = config.decode("utf8")
    return mapping


def stage(destination, ticket, trial):
    require(TRIAL.fullmatch(trial) and trial in ticket["trials"], "not an issued trial")
    destination.mkdir(mode=0o700)
    row = ticket["trials"][trial]
    payload = ticket["blobs"]
    folder, config = destination / "post", destination / "config.json"
    for name, key in row["files"].items():
        write_once(folder / blob(name), payload[key].encode())
    write_once(config, payload[row["configSha256"]].encode())
    seen = checked(folder, row["planSha256"], config)
    require(
        row["trial"] == trial
        and tree(folder) == row["files"]
        and canonical(row) == canonical({**seen, "files": row["files"]}),
        "different approved scope, package, execution reviewer or ticket",
    )
    return folder, config


def verify(doc):
    exact(doc, "format source workflowSha256 judge trials blobs")
    source = object_id(doc["source"])
    require(
        doc["format"] == "proven.assessment.ticket.v1"
        and doc["workflowSha256"]
        == digest(git("cat-file", "blob", source + ":" + WORKFLOW))
        and doc["judge"] == pins()
        and type(doc["trials"]) is dict
        and 1 <= len(doc["trials"]) <= 8
        and type(doc["blobs"]) is dict,
        "different workflow, driver or ticket",
    )
    referenced = set()
    for trial, row in doc["trials"].items():
        require(
            TRIAL.fullmatch(trial)
            and row["trial"] == trial
            and row["files"]["plan.json"] == row["planSha256"]
            and row["files"]["sdk.json"] == row["sdkSha256"]
            and row["files"]["scope/scope.json"] == row["scopeSha256"]
            and row["files"]["review/review.json"] == row["reviewSha256"]
            and row["replay"] is (row["task"] in ("AI10", "G7")),
            "substituted plan or assignment",
        )
        referenced.update(row["files"].values())
        referenced.add(row["configSha256"])
    require(referenced == doc["blobs"].keys(), "missing or extra ticket payload")
    for key, text in doc["blobs"].items():
        require(
            type(text) is str and "\0" not in text and digest(text.encode()) == key,
            "changed ticket bytes",
        )
        public({"record": text})
    require(len(canonical(doc)) <= MAX_ENVELOPE, "split assessment batch")


def check_commit(control, record):
    base = object_id(record["source"])
    raw = canonical(record)
    parents = git("show", "-s", "--format=%P", object_id(control)).decode().split()
    require(
        1 <= len(parents) <= 2
        and parents[-1] == base
        and git("diff", "--no-renames", "--name-status", base, control)
        == ("A\t" + POLICY + "\n").encode()
        and git("cat-file", "blob", control + ":" + POLICY) == raw,
        "controller changed outside assignment",
    )


def current():
    commit = git("rev-parse", "HEAD").decode().strip()
    require(
        os.environ["GITHUB_REPOSITORY"] == "hculap/Proven"
        and os.environ["GITHUB_REF"] == "refs/heads/" + BRANCH
        and os.environ["GITHUB_EVENT_NAME"] == "push"
        and os.environ["GITHUB_ACTOR"]
        == os.environ["GITHUB_TRIGGERING_ACTOR"]
        == "hculap"
        and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
        and os.environ["GITHUB_SHA"] == commit
        and os.environ["RUNNER_ENVIRONMENT"] == "github-hosted"
        and os.environ["RUNNER_ARCH"] == "X64"
        and os.uname().machine == "x86_64"
        and not git("status", "--porcelain", "--untracked-files=no"),
        "wrong workflow, local changes or replay",
    )
    raw = direct(REPO / POLICY).read_bytes()
    require(len(raw) <= MAX_ENVELOPE, "oversized ticket")
    data = parse(raw)
    verify(data)
    check_commit(commit, data)
    return data


def prepare(args):
    source = object_id(args.source)
    require(
        source == git("rev-parse", "HEAD").decode().strip()
        and POLICY not in inventory(source)
        and not git("status", "--porcelain", "--untracked-files=all"),
        "use an isolated clean checkout of the reviewed controller",
    )
    parent = object_id(args.previous) if args.previous else source
    require(1 <= len(args.plan) <= 8, "one to eight independent sessions")
    trials, records = {}, {}
    for location, expected, name in args.plan:
        directory, config = Path(location), Path(name)
        row = checked(directory, expected, config)
        require(row["trial"] not in trials, "duplicate trial")
        trials[row["trial"]] = {**row, "files": snapshot(directory, config, records)}
    doc = {
        "format": "proven.assessment.ticket.v1",
        "source": source,
        "trials": trials,
        "blobs": records,
        "judge": pins(),
        "workflowSha256": digest((REPO / WORKFLOW).read_bytes()),
    }
    verify(doc)
    with tempfile.TemporaryDirectory() as work:
        for trial in trials:
            stage(Path(work) / trial, doc, trial)
    direct(args.out.parent, True)
    require(
        not args.out.exists() and not args.out.is_symlink(),
        "fresh ticket output required",
    )
    tip = overlay(
        source,
        POLICY,
        canonical(doc),
        "ci: schedule reviewed model-free SDK assessments",
        parent,
    )
    check_commit(tip, doc)
    record = {"control": tip, "sha256": identity(doc), "assignment": doc}
    write_once(args.out, canonical(record))
    return {"control": tip, "trials": sorted(trials), "ticketSha256": identity(record)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    create = actions.add_parser("create", allow_abbrev=False)
    create.add_argument("--source", required=True)
    create.add_argument("--previous")
    create.add_argument(
        "--plan",
        nargs=3,
        action="append",
        required=True,
        metavar=("PACKAGE", "PLAN_SHA256", "MEASURED_CONFIG"),
    )
    create.add_argument("--out", type=Path, required=True)
    actions.add_parser("registry", allow_abbrev=False)
    args = parser.parse_args()
    if args.action == "create":
        sys.stdout.buffer.write(canonical(prepare(args)))
        return
    ticket = current()
    rows = ticket["trials"]
    with tempfile.TemporaryDirectory() as work:
        for trial in rows:
            stage(Path(work) / trial, ticket, trial)
    for label, selection in (
        ("primary", sorted(rows)),
        ("replay", sorted(k for k in rows if rows[k]["replay"])),
    ):
        print(label + "=" + canonical(selection).decode().strip())


if __name__ == "__main__":
    os.umask(0o077)
    main()
