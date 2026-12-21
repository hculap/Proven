"""Bind the four developer suites to one reviewed, signed SDK. Does not push."""

import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks/decision")]
import ticket as installed

from toolchain.ci.admission import git, inventory, object_id
from toolchain.ci.ticket import overlay
from toolchain.trials.channel import (
    canonical,
    decode,
    digest,
    public,
    require,
    write_once,
)

REF = "refs/heads/ci/proven-developer"
POLICY = "toolchain/developer/request.json"
WORKFLOW = ".github/workflows/developer.yml"
FORMAT = "proven.developer.request.v1"
SUITES = ["checks", "dev", "background", "strict"]
INPUTS = (
    "docs/POC-DEVELOPER-SCOPE.md",
    "docs/developer-inputs.sha256",
    "tests/sdk/warm_latency.py",
    "tests/sdk/probes.py",
    "tests/decision/audit.py",
    WORKFLOW,
    "toolchain/developer/assignment.py",
    "toolchain/developer/request_tests.py",
    "toolchain/developer/seal.sh",
    "toolchain/developer/closed.py",
    "toolchain/developer/hosted_signed.py",
    "toolchain/trials/release_import.py",
)
TREES = (
    "tools/proven/",
    "tests/sdk/developer/",
    "toolchain/install-checks/",
    "toolchain/cli/inputs/",
    "examples/hello/",
)


def freeze(files):
    return {
        name: value
        for name, value in files.items()
        if name in INPUTS or name.startswith(TREES)
    }


def request(source, raw, expected):
    sdk = installed.request(source, raw, expected)["sdk"]
    files = inventory(object_id(source))
    published = inventory(sdk["identity"]["revision"])
    require(
        POLICY not in files
        and all(key in files for key in INPUTS)
        and all(any(k.startswith(tree) for k in files) for tree in TREES)
        and files[WORKFLOW][0] == "100644"
        and freeze(files) == freeze(published),
        "require the original signed host, installation and developer exercise sources",
    )
    return {
        "format": FORMAT,
        "source": source,
        "workflowSha256": digest(git("cat-file", "blob", files[WORKFLOW][1])),
        "sdkSha256": expected,
        "sdk": sdk,
        "suites": SUITES.copy(),
    }


def check(control, doc):
    raw = public(doc)
    source = object_id(doc["source"])
    parents = git("show", "-s", "--format=%P", object_id(control)).decode().split()
    require(
        len(parents) in (1, 2)
        and parents[-1] == source
        and len(set(parents)) == len(parents)
        and git("diff", "--no-renames", "--name-status", source, control)
        == ("A\t" + POLICY + "\n").encode()
        and git("cat-file", "blob", control + ":" + POLICY) == raw
        and inventory(control)[POLICY][0] == "100644"
        and canonical(request(source, canonical(doc["sdk"]), doc["sdkSha256"])) == raw,
        "foreign or altered developer exercise",
    )


def current():
    env = os.environ
    control = object_id(env["GITHUB_SHA"])
    require(
        env["GITHUB_REF"] == REF
        and env["GITHUB_REPOSITORY"] == "hculap/Proven"
        and env["GITHUB_REPOSITORY_ID"] == "1503483368"
        and env["GITHUB_REPOSITORY_OWNER_ID"] == "2321124"
        and env["GITHUB_EVENT_NAME"] == "push"
        and env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == "hculap"
        and env["GITHUB_RUN_ATTEMPT"] == "1"
        and env["GITHUB_JOB"] == "developer"
        and env["SUITE"] in SUITES
        and git("rev-parse", "HEAD").decode().strip() == control
        and not git("status", "--porcelain", "--untracked-files=all"),
        "wrong source, job, branch, actor or repeated worker",
    )
    raw = (REPO / POLICY).read_bytes()
    doc = decode(raw)
    require(public(doc) == raw, "noncanonical developer assignment")
    check(control, doc)
    return doc


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", required=True)
    parser.add_argument("--previous")
    parser.add_argument("--descriptor", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    require(
        args.descriptor.resolve(strict=True) == args.descriptor
        and args.descriptor.is_file()
        and args.out.parent.resolve(strict=True) == args.out.parent
        and not args.out.exists()
        and not args.out.is_symlink(),
        "expected absolute authenticated descriptor and new output",
    )
    doc = request(args.source, args.descriptor.read_bytes(), args.sha256)
    parent = object_id(args.previous or args.source)
    tip = overlay(
        args.source,
        POLICY,
        public(doc),
        "ci: run developer suites on signed SDK",
        parent,
    )
    check(tip, doc)
    record = {"control": tip, "sha256": digest(public(doc)), "request": doc}
    write_once(args.out, public(record))
    print(tip, "ticket", record["sha256"], "record", digest(public(record)))


if __name__ == "__main__":
    os.umask(0o077)
    main()
