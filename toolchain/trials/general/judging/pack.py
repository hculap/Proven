"""Inspect a frozen submission and assemble independently authored post-trial expectations."""

import argparse
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import definitions
import expectations
import session
import subject
from sealed import (
    digest,
    encode,
    need,
    parse,
    path,
    pin,
    pins,
    separate,
    token,
    tree,
    write,
)


def recover(args):
    frozen = tree(args.frozen)
    prior = tree(args.prior)
    measurement = tree(args.measurement)
    raw, header = session.frozen(frozen, args.freeze_sha256)
    need(
        header["mode"] in ("new", "extension"),
        "supplied full projects already have frozen definitions",
    )
    criteria, _, cases, probes = expectations.oracle(raw)
    app, identity = session.submit(
        measurement, header, raw, args.source_sha256, args.measurement_sha256
    )
    subject.preapproval(
        frozen,
        args.freeze_sha256,
        prior,
        args.prior_sha256,
        parse(measurement["config.json"]),
        identity,
    )
    identity["planSha256"] = args.prior_sha256
    job = definitions.Subject(header, raw, app, criteria, cases, probes, identity)
    return job, frozen, prior, measurement


def requested_subject(args, evidence):
    job, frozen, prior, measurement = evidence
    inputs = tree(args.input)
    data, summary = definitions.assemble(job, inputs, args.input_sha256)
    author = token(parse(inputs["expectations.json"])["author"])
    staged = None
    if args.command == "verify":
        staged = tree(args.proposal)
        need(
            digest(staged["proposal.json"]) == args.proposal_sha256,
            "wrong post-submission proposal",
        )
    when = parse(staged["proposal.json"])["createdAtNs"] if staged is not None else time.time_ns()
    repeated = subject.proposal(
        frozen,
        args.freeze_sha256,
        "project",
        when,
        measurement=measurement,
        measurement_pin=args.measurement_sha256,
        prior=prior,
        prior_pin=args.prior_sha256,
        source_pin=args.source_sha256,
        definitions=data,
    )
    need(
        parse(repeated["proposal.json"])["session"] == job.identity
        and (staged is None or repeated == staged),
        "assembled files differ from recorded submission or review",
    )
    return data, summary, author, repeated


def reviewers(decisions, author, verified, executor, owner):
    names = {"verification.txt": verified, "execution.txt": executor}
    people = [token(name).casefold() for name in (author, verified, executor, owner)]
    need(
        len(set(people)) == len(people) and decisions.keys() == names.keys(),
        "separate expectation author, owner, verification and execution reviewers required",
    )
    for file, name in names.items():
        need(expectations.line(decisions[file], "reviewer") == name, "unexpected review identity")


def verify(args, author, post, frozen):
    need(author == args.expectations_author, "unexpected independent author")
    approved = tree(args.package)
    header = approved["plan.json"]
    need(digest(header) == args.plan_sha256, "unknown post-review plan")
    plan = parse(header)
    decisions = tree(args.votes)
    owner = expectations.line(post["owner.txt"], "reviewer")
    reviewers(decisions, author, args.verification_reviewer, args.execution_reviewer, owner)
    # This only validates fresh, already recorded votes. It cannot issue
    # either decision, change the sealed files or confer authority.
    repeated = subject.seal(
        post,
        args.proposal_sha256,
        frozen,
        args.freeze_sha256,
        decisions,
        args.votes_sha256,
        plan["frozenAtNs"],
    )
    need(
        repeated == approved
        and plan["mode"] == "project"
        and plan["changes"] == "exact"
        and plan["editable"] == plan["mcp"] == []
        and plan["grant"] is None,
        "different approved scope, submission, review, permissions or plan",
    )
    return {
        "status": "REVIEW_RECORDS_MATCH",
        "planSha256": args.plan_sha256,
        "votesSha256": args.votes_sha256,
        "reviewSha256": plan["reviewSha256"],
    }


def run(args):
    separate(*(v for v in vars(args).values() if isinstance(v, Path)))
    evidence = recover(args)
    job, frozen, _, _ = evidence
    if args.command == "inspect":
        result = definitions.inventory(job)
        if args.out:
            # Data only. Never import or execute a file from this directory.
            contents = {"worklist.json": encode(result), **subject.directory("submitted", job.app)}
            contents.update(subject.directory("predecessor", job.base))
            write(args.out, contents)
        return result
    data, summary, author, post = requested_subject(args, evidence)
    result = {
        "format": "proven.external.assembly.v1",
        "subjectSha256": job.subject_id,
        "definitionsSha256": digest(encode(pins(data))),
        "inputSha256": args.input_sha256,
        "author": author,
        "files": pins(data),
        "checkedLocations": summary,
        "status": "UNREVIEWED",
        "assessment": "NOT_ASSESSED",
        "grant": None,
    }
    if args.command == "assemble":
        write(args.out, data)
    else:
        result.update(verify(args, author, post, frozen))
    return result


def parser():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    subcommands = cli.add_subparsers(dest="command", required=True)
    for name in ("inspect", "assemble", "verify"):
        command = subcommands.add_parser(name, allow_abbrev=False)
        inputs = ["frozen", "prior", "measurement"]
        if name != "inspect":
            inputs.append("input")
        if name == "verify":
            inputs.extend(("votes", "proposal", "package"))
            command.add_argument("--expectations-author", required=True, type=token)
            command.add_argument("--verification-reviewer", required=True, type=token)
            command.add_argument("--execution-reviewer", required=True, type=token)
        else:
            command.add_argument("--out", required=name == "assemble", type=path)
        for label in inputs:
            command.add_argument("--" + label, type=path, required=True)
            option = {"package": "plan", "frozen": "freeze"}.get(label, label)
            command.add_argument("--" + option + "-sha256", type=pin, required=True)
        command.add_argument("--source-sha256", type=pin, required=True)
    return cli


def main():
    os.umask(0o077)
    args = parser().parse_args()
    try:
        result = run(args)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        RecursionError,
    ) as error:
        print(
            encode(
                {
                    "status": "REFUSED",
                    "grant": None,
                    "stage": args.command,
                    "reason": str(error)[:1000],
                }
            ).decode(),
            file=sys.stderr,
            end="",
        )
        return 3
    print(encode(result).decode(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
