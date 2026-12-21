"""Outer review for an already assembled native or public ticket. No signature or push."""

import argparse
import os
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain.ci.admission import object_id
from toolchain.trials.channel import identity, public, require, write_once
from toolchain.trials.judge.records import checksum, direct, read, tree

from . import development, queue

SUBJECT = "b7d0697fab4effd6552ca9917ee98c455f1c3e6f"
BINARY = "3b0ffaabd60cdbb66aa0def4d96b815650fa8d86da44e462467de32f7946ae43"
RECEIPT = "2115be70731fbe3c97d428bd6dc665d7175c9129b74c59806f84e2b22bfb3c02"


def export(destination, scope="public"):
    permit = development.reviewed()
    data = development.attachments(permit, scope)
    public({k: raw.decode() for k, raw in data.items()})
    direct(destination.parent, True)
    destination.mkdir(mode=0o700)
    for name, value in data.items():
        write_once(destination / name, value)
    index = tree(destination)
    require(
        index == {n: development.digest(v) for n, v in data.items()},
        "changed evidence export",
    )
    return index


def bound(record, control, docket, previous, scope="public"):
    doc = record["assignment"]
    require(
        record == queue.ticket(control, doc)
        and doc["mode"] == scope
        and scope in ("public", "native")
        and doc["source"] == SUBJECT
        and doc["operator"]["operatorSha256"] == BINARY
        and identity(doc["operator"]) == RECEIPT
        and doc["previous"] == previous
        and doc["docket"]["sha256"] == checksum(docket),
        "different reviewed scope, docket, authority or preceding reservation",
    )
    queue.check_commit(control, doc)
    queue.validate(doc)
    return {
        "control": control,
        "docketSha256": docket,
        "previous": previous,
        "ticketSha256": identity(record),
        "reviewedSource": doc["source"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--review-source", required=True)
    ops = parser.add_subparsers(dest="action", required=True)
    ex = ops.add_parser("export")
    ex.add_argument("--out", type=Path, required=True)
    pre = ops.add_parser("inspect")
    for action in (ex, pre):
        action.add_argument("--scope", choices=("native", "public"), default="public")
    pre.add_argument("--ticket", nargs=2, required=True, metavar=("PATH", "SHA256"))
    for name in ("control", "previous", "docket-sha256"):
        pre.add_argument("--" + name, required=True)
    args = parser.parse_args()
    queue.local(object_id(args.review_source))
    if args.action == "export":
        result = export(args.out, args.scope)
    else:
        ticket = read(Path(args.ticket[0]), checksum(args.ticket[1]))
        require(identity(ticket) == args.ticket[1], "noncanonical ticket")
        result = bound(
            ticket,
            object_id(args.control),
            args.docket_sha256,
            object_id(args.previous),
            args.scope,
        )
    sys.stdout.buffer.write(public(result))


if __name__ == "__main__":
    os.umask(0o077)
    main()
