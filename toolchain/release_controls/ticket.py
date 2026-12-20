"""Pin one reviewed, non-issuing acceptance-path observation. No signing or push."""

import argparse
import os
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.release_controls"

from toolchain.adjudication import queue, sources
from toolchain.ci.admission import git, inventory, object_id
from toolchain.ci.ticket import overlay
from toolchain.trials.channel import canonical, identity, public, require, write_once
from toolchain.trials.judge.records import checksum, decode, direct, exact, sha

BRANCH = "ci/proven-release-controls"
FLOW = ".github/workflows/release-controls.yml"
POLICY = "policy/release-controls.json"
TARGET = "b7d0697fab4effd6552ca9917ee98c455f1c3e6f"
BUILD_RECEIPT = "2115be70731fbe3c97d428bd6dc665d7175c9129b74c59806f84e2b22bfb3c02"
PROGRAM = "3b0ffaabd60cdbb66aa0def4d96b815650fa8d86da44e462467de32f7946ae43"
ONLY = "DISPOSABLE_NON_RELEASE_ONLY"
EXERCISES = ("opening", "missing", "swapped", "lost", "restored")
TRUSTED = (
    "toolchain/adjudication",
    "toolchain/ci/admission.py",
    "toolchain/ci/ticket.py",
    "toolchain/artifacts.py",
    "toolchain/host.sh",
    "toolchain/cycle/acceptance.lock.json",
    "toolchain/cycle/fetch_checker.py",
    "toolchain/trials/channel.py",
    "toolchain/trials/judge/records.py",
    ".github/workflows/adjudicate.yml",
    "tools/proven/examples/adjudicate.rs",
    "tools/proven/examples/adjudicate",
)


def roster(public_scope):
    """The original native dossiers remain independently usable."""
    sections = {"F": 15, "N": 7, "B": 18, "T": 14, "V": 11}
    if public_scope:
        sections.update(U=4, SDK=6, AG=6, AIV=6, AI=10, SI=5)
    return {
        "T14-replay",
        *(f"M{i}" for i in range(6)),
        *(f"G{i}" for i in range(1, 10 if public_scope else 7)),
        *(
            f"{name}{k:02}"
            for name, count in sections.items()
            for k in range(1, count + 1)
        ),
    }


def text(value):
    return type(value) is str and bool(value.strip()) and "\0" not in value


def prereqs(doc):
    """Require the original, complete external decisions before any checker exercise."""
    queue.check_docket(doc)
    files = doc["docket"]["files"]
    review = decode(files["docket.json"].encode())
    require(
        review["records"].keys() == roster(doc["mode"] == "public")
        and text(review["reviewer"])
        and all(
            type(review[k]) is int and review[k] > 0
            for k in ("bootstrapMs", "recheckMs")
        ),
        "unreviewed or incomplete prerequisite roster",
    )
    for name in review["records"]:
        record = decode(files[f"records/{name}.json"].encode())
        require(
            record["status"] == "VERIFIED"
            and record["gaps"] == []
            and all(text(record[key]) for key in ("reviewer", "reason", "revision"))
            and record["evidence"]
            and all(
                type(record[k]) is list and record[k] and all(map(text, record[k]))
                for k in ("locations", "command")
            )
            and record["runId"] not in (".", "..")
            and re.fullmatch(r"[a-zA-Z0-9._-]{1,160}", record["runId"]),
            "unverified prerequisite " + name,
        )
        linked = {
            "T13": "extension",
            "T14": "reproduction",
            "T14-replay": "replay",
        }.get(name)
        if linked:
            subject = doc["roles"][linked]
            require(
                record["revision"] == subject["commit"]
                and record["runId"] == subject["runId"],
                "review refers to a different run " + name,
            )
    return review


def permission(doc, review):
    """No fallback, implicit authority, self-issued approval or production state import."""
    permit = doc["permission"]
    exact(
        permit,
        "format purpose scope reviewer rationale source operatorReceiptSha256 "
        "auditReceiptSha256 docketSha256 ag05Sha256 exercises",
    )
    require(
        permit["format"] == "proven.release.controls.permission.v1"
        and permit["purpose"] == ONLY
        and permit["scope"] == doc["mode"]
        and text(permit["reviewer"])
        and text(permit["rationale"])
        and permit["source"] == doc["source"]
        and permit["operatorReceiptSha256"] == BUILD_RECEIPT
        and permit["auditReceiptSha256"] == identity(doc["audit"])
        and permit["docketSha256"] == doc["docket"]["sha256"]
        and permit["ag05Sha256"]
        == (checksum(review["records"]["AG05"]) if doc["mode"] == "public" else None)
        and permit["exercises"] == list(EXERCISES),
        "require explicit non-release authority for these exact inputs and exercises",
    )


def artifact_source(doc):
    op, audit = doc["operator"], doc["audit"]
    require(
        identity(op) == BUILD_RECEIPT
        and op["operatorSha256"] == PROGRAM
        and op["source"] == TARGET
        and op["mode"] == "build"
        and op["status"] == "PASS"
        and op["origin"]["run"] == 50598039588,
        "unrecognized operator build",
    )
    queue.receipt(op)
    original = queue.receipt(audit)
    require(
        audit["status"] == "PASS"
        and audit["mode"] == "audit"
        and audit["source"] == TARGET
        and audit["operatorSha256"] == PROGRAM
        and original["operator"] == op
        and original["roles"] == doc["roles"]
        and audit["stateSha256"] == identity({})
        and audit["outputSha256"] == identity({}),
        "unrelated or incomplete prior audit",
    )
    sources.roster(doc["roles"])


def committed(control):
    raw = git("cat-file", "blob", object_id(control) + ":" + POLICY)
    doc = decode(raw)
    require(public(doc) == raw, "noncanonical control")
    return doc


def check_overlay(control, doc):
    source = object_id(doc["source"])
    parents = ([object_id(doc["previous"])] if doc["previous"] else []) + [source]
    require(
        git("show", "-s", "--format=%P", object_id(control)).decode().split() == parents
        and git("diff", "--no-renames", "--name-status", source, control)
        == ("A\t" + POLICY + "\n").encode()
        and committed(control) == doc,
        "unrelated overlay, ref or extra change",
    )


def validate(doc):
    exact(
        doc,
        "format purpose source previous workflowSha256 checkerLockSha256 mode "
        "operator audit roles docket permission",
    )
    public(doc)
    source = object_id(doc["source"])
    require(
        doc["format"] == "proven.release.controls.ticket.v1"
        and doc["purpose"] == ONLY
        and doc["mode"] in ("native", "public")
        and source != doc["previous"]
        and doc["workflowSha256"] == sha(sources.REPO / FLOW)
        and doc["checkerLockSha256"] == sha(sources.LOCK)
        and not git("diff", "--name-only", TARGET, source, "--", *TRUSTED),
        "unknown test controller or change to the trusted adjudication path",
    )
    ancestor = doc["previous"]
    while ancestor is not None:
        previous = committed(ancestor)
        check_overlay(ancestor, previous)
        require(
            previous["format"] == doc["format"]
            and previous["purpose"] == ONLY
            and previous["permission"] != doc["permission"],
            "cannot reuse the previous exercise or release chain",
        )
        ancestor = previous["previous"]
    artifact_source(doc)
    permission(doc, prereqs(doc))


def ticket(control, doc):
    return {"control": control, "assignment": doc, "sha256": identity(doc)}


def clean(source):
    queue.local(source)
    require(POLICY not in inventory(source), "source already contains an exercise")


def current():
    env = os.environ
    ctrl = git("rev-parse", "HEAD").decode().strip()
    require(
        env["GITHUB_REPOSITORY"] == "hculap/Proven"
        and env["GITHUB_REPOSITORY_ID"] == "1503483368"
        and env["GITHUB_REF"] == "refs/heads/" + BRANCH
        and env["GITHUB_EVENT_NAME"] == "push"
        and env["GITHUB_SHA"] == ctrl
        and env["GITHUB_RUN_ATTEMPT"] == "1"
        and env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == "hculap"
        and env["GITHUB_ACTOR_ID"] == "2321124"
        and env["RUNNER_ENVIRONMENT"] == "github-hosted"
        and env["RUNNER_ARCH"] == "X64"
        and os.uname().machine == "x86_64"
        and not git("status", "--porcelain", "--untracked-files=all"),
        "wrong host, ref, actor or dirty control",
    )
    doc = committed(ctrl)
    check_overlay(ctrl, doc)
    validate(doc)
    return ticket(ctrl, doc)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", required=True)
    parser.add_argument("--previous")
    parser.add_argument("--mode", choices=("native", "public"), required=True)
    for name in ("operator", "audit", "docket", "permission"):
        parser.add_argument(
            "--" + name, nargs=2, required=True, metavar=("PATH", "SHA256")
        )
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    clean(args.source)
    direct(args.out.parent, True)
    require(
        not args.out.exists() and not args.out.is_symlink(),
        "provide a fresh ticket path",
    )
    audit = queue.reference(args.audit)
    doc = {
        "format": "proven.release.controls.ticket.v1",
        "purpose": ONLY,
        "source": args.source,
        "previous": args.previous,
        "mode": args.mode,
        "workflowSha256": sha(sources.REPO / FLOW),
        "checkerLockSha256": sha(sources.LOCK),
        "operator": queue.reference(args.operator),
        "audit": audit,
        "roles": queue.receipt(audit)["roles"],
        "docket": queue.documents(args.docket),
        "permission": queue.reference(args.permission),
    }
    validate(doc)
    tip = overlay(
        args.source,
        POLICY,
        canonical(doc),
        "test: request isolated release-path controls",
        args.previous or args.source,
    )
    check_overlay(tip, doc)
    proposal = ticket(tip, doc)
    write_once(args.out, public(proposal))
    print(tip, identity(proposal))


if __name__ == "__main__":
    main()
