"""One reviewed signed SDK and no candidate arguments. This creates no ref or push."""

import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))
from toolchain.ci.admission import git, inventory, object_id
from toolchain.ci.ticket import overlay
from toolchain.release.trust import number, policy_fields, tag
from toolchain.trials.channel import PIN, canonical, decode, digest, public, require, write_once

BRANCH = "refs/heads/ci/proven-installed-controls"
POLICY = "toolchain/install-checks/decision/request.json"
WORKFLOW = ".github/workflows/installed-controls.yml"
FORMAT = "proven.installed-controls.v1"
SIGNER = ".github/workflows/release.yml"
MATCH = (
    "release/download.sh",
    "release/install.sh",
    SIGNER,
    "toolchain/cli/hello-control.json",
    "toolchain/compiler.lock.json",
    "toolchain/library.lock.json",
    "toolchain/cycle/acceptance.lock.json",
)
SDK_FIELDS = {
    "archiveSha256",
    "artifact",
    "cliSha256",
    "compilerSha256",
    "fixtureSha256",
    "format",
    "identity",
    "intentSha256",
    "measurementToolSha256",
    "operatorSha256",
    "receiptSha256",
    "release",
    "sdkLockSha256",
    "signed",
    "straceSha256",
}


def descriptor(raw, expected):
    require(PIN.fullmatch(expected) and digest(raw) == expected, "different descriptor")
    sdk = decode(raw)
    require(
        raw == public(sdk)
        and sdk.keys() == SDK_FIELDS
        and all(PIN.fullmatch(v) for k, v in sdk.items() if k.endswith("Sha256"))
        and sdk["format"] == "proven.operator.sdk.v1"
        and sdk["signed"] is True,
        "an externally authenticated signed SDK descriptor is mandatory",
    )
    release = sdk["release"]
    info = sdk["identity"]
    policy = release["authority"]["policy"]
    require(
        release["format"] == "proven.operator.release.v1"
        and release["tag"] == tag(policy_fields(policy), policy["sequence"])
        and info["ref"] == "refs/tags/" + release["tag"] == policy["sourceRef"]
        and object_id(info["revision"]) == policy["sourceRevision"]
        and info["runId"] == f"gh-{info['run']}-{info['attempt']}"
        and number(info["run"])
        and number(info["attempt"])
        and sdk["compilerSha256"] == policy["compilerSha256"],
        "inconsistent signed SDK, source or tag",
    )
    return sdk


def request(source, raw, expected):
    sdk = descriptor(raw, expected)
    base = inventory(object_id(source))
    published = inventory(sdk["identity"]["revision"])
    require(
        POLICY not in base
        and base[WORKFLOW][0] == "100644"
        and digest(git("cat-file", "blob", base[SIGNER][1]))
        == sdk["release"]["authority"]["workflowSha256"]
        and all(base[name] == published[name] for name in MATCH),
        "use a reviewed controller with the same installer, signer workflow and locks",
    )
    return {
        "format": FORMAT,
        "source": source,
        "workflowSha256": digest(git("cat-file", "blob", base[WORKFLOW][1])),
        "sdkSha256": expected,
        "sdk": sdk,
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
        "foreign or altered operator ticket",
    )


def current():
    env = os.environ
    control = object_id(env["GITHUB_SHA"])
    require(
        env["GITHUB_REF"] == BRANCH
        and env["GITHUB_REPOSITORY"] == "hculap/Proven"
        and env["GITHUB_REPOSITORY_ID"] == "1503483368"
        and env["GITHUB_REPOSITORY_OWNER_ID"] == "2321124"
        and env["GITHUB_EVENT_NAME"] == "push"
        and env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == "hculap"
        and env["GITHUB_RUN_ATTEMPT"] == "1"
        and env["GITHUB_JOB"] == "installed"
        and git("rev-parse", "HEAD").decode().strip() == control
        and not git("status", "--porcelain"),
        "wrong checkout, branch, actor or repeated worker",
    )
    raw = (REPO / POLICY).read_bytes()
    doc = decode(raw)
    require(public(doc) == raw, "noncanonical operator ticket")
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
    tip = overlay(args.source, POLICY, public(doc), "ci: exercise signed installed checker", parent)
    check(tip, doc)
    record = {"control": tip, "sha256": digest(public(doc)), "request": doc}
    write_once(args.out, public(record))
    print(tip, "ticket", record["sha256"], "record", digest(public(record)))


if __name__ == "__main__":
    os.umask(0o077)
    main()
