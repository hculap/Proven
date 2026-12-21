"""Package already reviewed records for an audited release. No votes or submissions."""

import argparse
import os
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain.trials.channel import canonical, identity, public, write_once
from toolchain.trials.judge.records import (
    checksum,
    decode,
    digest,
    direct,
    exact,
    read,
    require,
    tree,
)

from . import queue, sources

PROFILES = {
    "native": {"F": 15, "N": 7, "V": 11, "T": 14, "B": 18},
    "public": {"SDK": 6, "U": 4, "AG": 6, "AIV": 6, "AI": 10, "SI": 5},
}
TRIALS = {"T13": "extension", "T14": "reproduction", "T14-replay": "replay"}
RECORD = "id status reviewer reason revision runId command locations evidence gaps"


def roster(scope):
    require(scope in PROFILES, "unknown release scope")
    counts = dict(PROFILES["native"])
    if scope == "public":
        counts.update(PROFILES["public"])
    result = {"T14-replay", *(f"M{i}" for i in range(6))}
    result.update(f"G{i}" for i in range(1, 10 if scope == "public" else 7))
    for group, last in counts.items():
        result.update(f"{group}{n:02}" for n in range(1, last + 1))
    return sorted(result)


def text(value):
    return type(value) is str and value.strip() and "\0" not in value


def validate(record, name, rows):
    exact(record, RECORD)
    require(
        record["id"] == name
        and record["status"] == "VERIFIED"
        and record["gaps"] == []
        and all(text(record[k]) for k in ("reason", "reviewer", "revision", "runId"))
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", record["runId"])
        and all(
            type(record[k]) is list and record[k] and all(map(text, record[k]))
            for k in ("command", "locations")
        )
        and type(record["evidence"]) is dict
        and record["evidence"],
        f"missing review or unresolved finding for {name}",
    )
    if name in TRIALS:
        role = rows[TRIALS[name]]
        require(
            record["runId"] == role["runId"] and record["revision"] == role["commit"],
            f"wrong trial subject for {name}",
        )


def assemble(review, audit, ticket, root):
    """The review file commits to every authored finding and the exact audit."""
    exact(
        review,
        "format scope reviewer auditSha256 records bootstrapMs recheckMs differences",
    )
    mode = review["scope"]
    require(
        review["format"] == "proven.external.review.v1"
        and text(review["reviewer"])
        and audit["mode"] == ticket["mode"] == "audit"
        and audit["status"] == "PASS"
        and audit["operatorSha256"] == ticket["operator"]["operatorSha256"]
        and audit["checkerSha256"] == sources.BINDING
        and review["auditSha256"] == identity(audit)
        and type(review["records"]) is dict
        and sorted(review["records"]) == roster(mode)
        and type(review["differences"]) is dict
        and review["differences"].keys() <= {"reproduction", "replay"}
        and all(map(text, review["differences"].values()))
        and all(
            type(review[k]) is int and 0 < review[k] < 2**64
            for k in ("bootstrapMs", "recheckMs")
        ),
        "incomplete review, wrong audit or missing timing",
    )
    rows = ticket["roles"]
    inputs, files = queue.subjects(audit, rows)
    # Index the reviewer-owned directory first. Never follow a path supplied
    # by a finding. Read each selected file once, then use those immutable bytes.
    entries = tree(direct(root, True))
    supplied = set()
    for name in roster(mode):
        key = f"records/{name}.json"
        pin = checksum(review["records"][name])
        require(entries.get(key) == pin, f"unreviewed or missing {key}")
        raw = direct(root / key).read_bytes()
        record = decode(raw)
        require(canonical(record) == raw and digest(raw) == pin, f"changed {key}")
        validate(record, name, rows)
        files[key] = raw.decode()
        supplied.add(key)
        for ref, expected in record["evidence"].items():
            entry = "support/" + ref
            expected = checksum(expected)
            if entry not in files:
                require(entries.get(entry) == expected, f"unknown evidence for {name}")
                raw = direct(root / entry).read_bytes()
                require(digest(raw) == expected, f"changed evidence for {name}")
                files[entry] = raw.decode()
                supplied.add(entry)
            require(
                digest(files[entry].encode()) == expected, f"mixed evidence for {name}"
            )
    require(supplied == entries.keys(), "unexpected files in author directory")
    docket = {
        "format": "proven.release.docket.v1",
        "scope": mode,
        "controller": rows["base"]["commit"],
        "reviewer": review["reviewer"],
        "inputs": inputs,
        "records": review["records"],
        "bootstrapMs": review["bootstrapMs"],
        "recheckMs": review["recheckMs"],
        "differences": review["differences"],
        "checkerSha256": audit["checkerSha256"],
        "operatorSha256": audit["operatorSha256"],
    }
    files["docket.json"] = public(docket).decode()
    payload = {"sha256": identity(docket), "files": files}
    queue.check_docket({**ticket, "mode": mode, "audit": audit, "docket": payload})
    return payload


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", nargs=2, metavar=("FILE", "SHA256"), required=True)
    parser.add_argument("--audit", nargs=2, metavar=("FILE", "SHA256"), required=True)
    parser.add_argument("--authored", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    audit = read(Path(args.audit[0]), args.audit[1])
    require(identity(audit) == args.audit[1], "noncanonical audit")
    original = queue.receipt(audit)
    queue.validate(original)
    review = read(Path(args.review[0]), args.review[1])
    payload = assemble(review, audit, original, args.authored)
    if review["scope"] == "public":
        from . import development

        development.confirm(original, audit, payload["files"], assembled=True)
    direct(args.out.parent, True)
    args.out.mkdir(mode=0o700)
    for name, body in payload["files"].items():
        write_once(args.out / name, body.encode())
    require(
        queue.documents((args.out, payload["sha256"])) == payload,
        "different package on readback",
    )
    print("Review package SHA-256", payload["sha256"])


if __name__ == "__main__":
    main()
