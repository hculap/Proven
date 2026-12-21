"""A signed SDK, three supplemental AG05 suites and one reviewed control commit."""

import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
import assignment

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

REF = "refs/heads/ci/proven-developer-faults"
POLICY = "toolchain/developer/faults/request.json"
WORKFLOW = ".github/workflows/developer-faults.yml"
FORMAT = "proven.developer.faults.v1"
SUITES = ("dev", "background", "strict")
GUEST = "tests/decision/development/"
HOST = "toolchain/developer/faults/"
SUPPORT = (
    "tests/decision/loss.py",
    "toolchain/developer/collect.py",
    "toolchain/developer/collect_tests.py",
    "docs/POC-AGENT-SCOPE.md",
    "toolchain/swap.sh",
)


def request(source, raw, expected):
    # Re-derive the original signed host closure. Only the additional observer
    # and its own workflow come from the separate operator revision.
    signed = assignment.request(source, raw, expected)
    files = inventory(object_id(source))
    published = inventory(signed["sdk"]["identity"]["revision"])
    require(
        POLICY not in files
        and all(k in files and files[k] == published.get(k) for k in SUPPORT)
        and all(
            k in files
            for k in (
                WORKFLOW,
                HOST + "control.py",
                HOST + "worker.py",
                HOST + "retired.py",
                HOST + "seal.sh",
                HOST + "observe.py",
                HOST + "test_controls.py",
                GUEST + "guest.sh",
                GUEST + "mounts.py",
                GUEST + "control.py",
                GUEST + "records.py",
                GUEST + "run.py",
                GUEST + "cases.py",
                GUEST + "audit.py",
                GUEST + "test_offline.py",
            )
        ),
        "different support implementation or missing observation tools",
    )
    paths = sorted(k for k in files if k == WORKFLOW or k.startswith((GUEST, HOST)))
    require(
        all(files[k][0] in ("100644", "100755") for k in paths),
        "expected regular supplemental files",
    )
    extra = {k: digest(git("cat-file", "blob", files[k][1])) for k in paths}
    return {
        "format": FORMAT,
        "source": source,
        "workflowSha256": extra[WORKFLOW],
        "sdkSha256": expected,
        "sdk": signed["sdk"],
        "suites": list(SUITES),
        "signedRequestSha256": digest(public(signed)),
        "observerFiles": extra,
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
        and public(request(source, canonical(doc["sdk"]), doc["sdkSha256"])) == raw,
        "unreviewed or mixed developer fault control",
    )
    return parents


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
        and env["GITHUB_JOB"] == "controls"
        and env["SUITE"] in SUITES
        and git("rev-parse", "HEAD").decode().strip() == control
        and not git("status", "--porcelain", "--untracked-files=all"),
        "wrong source, job, branch, actor or repeated worker",
    )
    doc = decode((REPO / POLICY).read_bytes())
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
    tip = overlay(
        args.source,
        POLICY,
        public(doc),
        "ci: exercise signed developer checker refusal paths",
        object_id(args.previous or args.source),
    )
    check(tip, doc)
    record = {"control": tip, "sha256": digest(public(doc)), "request": doc}
    write_once(args.out, public(record))
    print(tip, "ticket", record["sha256"], "record", digest(public(record)))


if __name__ == "__main__":
    os.umask(0o077)
    main()
