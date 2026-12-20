"""Recheck one worker or rehydrate a whole release from its exact original run trees."""

import argparse
import os
import shutil
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain.trials.channel import canonical, identity, require, write_once
from toolchain.trials.judge.records import checksum, direct, read, sha, tree

from . import observations as obs
from . import queue, transport
from . import sources as s


def verify(ticket, pin):
    doc = ticket["assignment"]
    require(
        ticket == queue.ticket(ticket["control"], doc) and identity(ticket) == pin,
        "unapproved ticket",
    )
    queue.local(doc["source"])
    queue.check_commit(ticket["control"], doc)
    queue.validate(doc)
    return doc


def inspect(ticket, origin, root):
    pkg = root / "package"
    result = obs.summary(pkg, ticket, origin["run"])
    require(
        result == read(pkg / "result.json")
        and sha(pkg / "result.json") == identity(result)
        and (result["status"] == "PASS") == (origin["conclusion"] == "success"),
        "independent replay differs from worker",
    )
    auth = {"format": "proven.adjudication.acquisition.v1", "origin": origin, **result}
    queue.receipt(auth)
    return auth


def fetch(args):
    ticket = read(args.ticket, args.ticket_sha256)
    doc = verify(ticket, args.ticket_sha256)
    out = args.out
    out.mkdir(mode=0o700)
    write_once(out / "ticket.json", canonical(ticket))
    origin = {
        "run": s.positive(args.run),
        "control": ticket["control"],
        "ref": "refs/heads/" + s.BRANCH,
        "workflow": s.WORKFLOW,
        "attempt": 1,
    }
    origin.update(transport.package(origin, out, keep=True))
    write_once(out / "origin.json", canonical(origin))
    auth = inspect(ticket, origin, out)
    if auth["status"] == "PASS" and doc["mode"] == "audit":
        inputs, files = queue.subjects(auth, doc["roles"])
        write_once(out / "subjects.json", canonical(inputs))
        for name, text in files.items():
            write_once(out / name, text.encode())
    write_once(out / "authenticated.json", canonical(auth))
    print(auth["status"], auth["mode"], identity(auth), auth["operatorSha256"])
    return 0 if auth["status"] == "PASS" else 3


def hydrate(pkg, doc, folders, target):
    """All output is written as regular non-executable files. A manifest is never a substitute."""
    files = {k: read(pkg / "inventories" / (k + ".json")) for k in s.ROLES}
    require(
        folders.keys() == files.keys()
        and all(tree(folders[k]) == v for k, v in files.items()),
        "incomplete, stale or unrelated original run tree",
    )
    request = doc["docket"]["files"]
    carried = obs.layout(files, request)
    output = read(pkg / "output.json")
    new = obs.delta(output, carried, True)
    require(new == tree(pkg / "new"), "unavailable or changed release bytes")
    direct(target.parent, True)
    require(
        not target.exists() and not target.is_symlink(), "use a fresh absolute output"
    )
    with transport.temporary(target.parent) as tmp:
        folder = tmp / target.name
        folder.mkdir(mode=0o700)
        for key, pin in output.items():
            file = folder / key
            file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if key in carried:
                role, name, _ = carried[key]
                if role == "docket":
                    write_once(file, request[name].encode())
                else:
                    shutil.copyfile(direct(folders[role] / name), file)
            else:
                shutil.copyfile(direct(pkg / "new" / key), file)
            require(sha(file) == pin, "source changed during materialization")
            file.chmod(0o400)
        require(tree(folder) == output, "different reconstructed report")
        folder.rename(target)


def restore(args):
    receipt = queue.reference(args.authenticated)
    root = Path(args.authenticated[0]).parent
    ticket = read(root / "ticket.json", receipt["ticketSha256"])
    doc = verify(ticket, receipt["ticketSha256"])
    require(
        doc["mode"] in s.RELEASE
        and receipt["status"] == "PASS"
        and args.out.name == doc["roles"]["base"]["runId"]
        and inspect(ticket, receipt["origin"], root) == receipt,
        "no authenticated release or different output run ID",
    )
    folders = {k: Path(v) for k, v in args.run}
    require(
        len(folders) == len(args.run) == 4
        and all(
            path.name == doc["roles"][role]["runId"] for role, path in folders.items()
        ),
        "supply four original absolute run directories",
    )
    hydrate(root / "package", doc, folders, args.out)
    require(
        identity(tree(args.out)) == receipt["outputSha256"], "different final inventory"
    )
    print(args.out, receipt["outputSha256"], sha(args.out / "report.json"))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    get = actions.add_parser("fetch", allow_abbrev=False)
    get.add_argument("--ticket", type=Path, required=True)
    get.add_argument("--ticket-sha256", type=checksum, required=True)
    get.add_argument("--run", type=int, required=True)
    restore_p = actions.add_parser("restore", allow_abbrev=False)
    restore_p.add_argument("--authenticated", nargs=2, required=True)
    restore_p.add_argument("--run", nargs=2, action="append", required=True)
    for p in (get, restore_p):
        p.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    direct(args.out.parent, True)
    return (fetch if args.action == "fetch" else restore)(args)


if __name__ == "__main__":
    sys.exit(main())
