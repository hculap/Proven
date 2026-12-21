"""Bind the five iteration sessions to one reviewed, signed SDK. Does not push."""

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

REF = "refs/heads/ci/proven-iteration"
POLICY = "toolchain/iteration/request.json"
WORKFLOW = ".github/workflows/iteration.yml"
FORMAT = "proven.iteration.request.v1"
SUITES = ["endpoint", "domain", "prove", "build", "background"]
REQUIREMENTS = "docs/POC-ITERATION-SCOPE.md"
PIN = "21e8e02827ae24c2cceb629e982bbc6915b77b4ea568df4b34a890c349403fc9"
GUEST = "tests/sdk/iteration/guest.sh"
AUTHOR = "codex-coordinator"
OBSERVERS = (
    "tests/sdk/probes.py",
    "tests/decision/audit.py",
    "toolchain/developer/collect.py",
    "toolchain/actions.py",
    *(f"toolchain/install-checks/{name}.py" for name in ("common", "ledger", "proofs")),
    *(
        f"toolchain/iteration/{name}.py"
        for name in ("assignment", "collect", "hosted", "controls", "qualification")
    ),
)
ORACLE = (
    "tests/sdk/probes.py",
    *(
        f"tests/sdk/iteration/{name}.py"
        for name in ("fixtures", "limits", "observe", "scenarios", "run", "domain")
    ),
    *(
        f"tests/sdk/developer/{name}.py"
        for name in ("capture", "cases", "jobs", "subjects")
    ),
)


def blob(files, key):
    mode, oid = files[key]
    require(mode in ("100644", "100755"), "indirect operator file")
    return git("cat-file", "blob", object_id(oid))


def hashes(files):
    observed = {
        key
        for key in files
        if key.startswith(("tests/sdk/iteration/", "tests/sdk/developer/"))
        and key.endswith(".py")
        and key.count("/") == 3
    }.union(OBSERVERS)
    require(set(ORACLE) <= observed, "missing oracle modules")
    observed = {k: digest(blob(files, k)) for k in sorted(observed)}
    oracle = {Path(key).name: observed[key] for key in ORACLE}
    require(len(oracle) == len(ORACLE), "oracle basename collision")
    return digest(canonical(oracle)[:-1]), digest(canonical(observed))


def request(source, raw, expected):
    sdk = installed.request(source, raw, expected)["sdk"]
    files = inventory(object_id(source))
    require(
        source == sdk["identity"]["revision"]
        and POLICY not in files
        and digest(blob(files, REQUIREMENTS)) == PIN
        and blob(files, "docs/iteration-inputs.sha256")
        == (PIN + "  " + REQUIREMENTS + "\n").encode()
        and all(
            key in files
            for key in (
                GUEST,
                "toolchain/iteration/seal.sh",
                "tests/sdk/iteration/audit.py",
            )
        )
        and files[WORKFLOW][0] == "100644",
        "expected frozen, complete signed sources for all measured edits",
    )
    return {
        "format": FORMAT,
        "source": source,
        "workflowSha256": digest(blob(files, WORKFLOW)),
        "requirementsSha256": PIN,
        "oracleSha256": hashes(files)[0],
        "author": AUTHOR,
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
        "foreign or altered iteration exercise",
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
        and env["GITHUB_JOB"] == "iteration"
        and env["SUITE"] in SUITES
        and git("rev-parse", "HEAD").decode().strip() == control
        and not git("status", "--porcelain", "--untracked-files=all"),
        "wrong source, job, branch, actor or repeated worker",
    )
    raw = (REPO / POLICY).read_bytes()
    doc = decode(raw)
    require(public(doc) == raw, "noncanonical iteration assignment")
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
        "ci: run iteration suites on signed SDK",
        parent,
    )
    check(tip, doc)
    record = {"control": tip, "sha256": digest(public(doc)), "request": doc}
    write_once(args.out, public(record))
    print(tip, "ticket", record["sha256"], "record", digest(public(record)))


if __name__ == "__main__":
    os.umask(0o077)
    main()
