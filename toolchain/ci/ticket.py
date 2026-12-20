"""Create an operator commit after static review, without changing branches.

This command cannot approve new semantics. It never pushes. The trusted
controller only accepts a separately published commit on the external ref.
"""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.ci.admission import (
    TICKET,
    Rejected,
    digest,
    encode,
    git,
    inventory,
    object_id,
    require,
    verify,
)


def overlay(base, name, data, message, parent):
    with tempfile.TemporaryDirectory() as work:
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(work) / "index"))

        def call(*args, raw=b""):
            return (
                subprocess.check_output(
                    ["git", "-C", REPO, "-c", "core.hooksPath=/dev/null", *args],
                    env=env,
                    input=raw,
                )
                .decode()
                .strip()
            )

        oid = object_id(call("hash-object", "-w", "--stdin", raw=data))
        call("read-tree", base)
        call("update-index", "--add", "--cacheinfo", "100644", oid, name)
        tree = object_id(call("write-tree"))
        parents = ["-p", object_id(parent)]
        if parent != base:
            parents.extend(["-p", object_id(base)])
        return object_id(call("commit-tree", tree, *parents, "-m", message))


def create(args):
    control_base = object_id(args.baseline)
    parent = object_id(args.previous) if args.previous else control_base
    require(TICKET not in inventory(control_base), "baseline cannot supply a ticket")
    if args.denial_control:
        require(
            not args.subject and not args.edit, "denial is a separate inert subject"
        )
        subject = overlay(
            control_base,
            TICKET,
            encode({"approved": True}),
            "test: attempt an inert self-approval in a static review fixture",
            control_base,
        )
        purpose = "denial-control"
    elif args.subject:
        subject = object_id(args.subject)
        require(args.edit, "list all approved path=sha256 changes")
        purpose = "application"
    else:
        require(not args.edit, "expected an independent application subject")
        subject = control_base
        purpose = "initial"
    changes = {}
    for value in args.edit:
        path, pin = value.rsplit("=", 1)
        require(path not in changes, "duplicate edit")
        changes[path] = pin
    raw = encode(
        {
            "version": 1,
            "purpose": purpose,
            "subject": subject,
            "baseline": control_base,
            "expectedTree": git("rev-parse", subject + "^{tree}").decode().strip(),
            "changes": changes,
            "inspection": args.inspection,
        }
    )
    commit = overlay(
        control_base,
        TICKET,
        raw,
        "ci: submit a reviewed snapshot for " + purpose,
        parent,
    )
    try:
        verify(commit, raw)
    except Rejected as error:
        require(
            purpose == "denial-control"
            and str(error).startswith("different additions"),
            "unintended rejection: " + str(error),
        )
    else:
        require(
            purpose != "denial-control", "static self-approval unexpectedly accepted"
        )
    return {
        "control": commit,
        "subject": subject,
        "purpose": purpose,
        "ticketSha256": digest(raw),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--baseline", required=True, help="trusted full commit id")
    parser.add_argument(
        "--previous", help="previous controller ref, required on subsequent submissions"
    )
    parser.add_argument(
        "--inspection", required=True, help="static reviewer findings and limits"
    )
    parser.add_argument("--subject")
    parser.add_argument("--edit", action="append", default=[])
    parser.add_argument("--denial-control", action="store_true")
    sys.stdout.buffer.write(encode(create(parser.parse_args())))
