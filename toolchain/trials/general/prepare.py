"""Freeze external criteria and package an isolated operator review. Never execute submitted code."""

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import session
import subject
from sealed import digest, encode, need, parse, path, pin, pins, separate, tree, write


def run(args):
    command = args.command
    roots = [p for p in vars(args).values() if isinstance(p, Path)]
    separate(*roots)
    if command == "digest":
        return {"sha256": digest(encode(pins(tree(args.input))))}
    if command == "collect":
        saved, result = session.collect(args.measurement)
        write(args.out, saved)
        return result
    if command == "freeze":
        raw = tree(args.oracle)
        meta = session.freeze(raw, time.time_ns())
        contents = {"freeze.json": encode(meta), **subject.directory("inputs", raw)}
        write(args.out, contents)
        return {
            "freezeSha256": digest(contents["freeze.json"]),
            "task": meta["task"],
            "grant": None,
        }
    frozen = tree(args.frozen)
    if command in ("development", "supplied", "project"):
        if command == "project":
            kw = {
                "measurement": tree(args.measurement),
                "measurement_pin": args.measurement_sha256,
                "prior": tree(args.prior),
                "prior_pin": args.prior_sha256,
                "source_pin": args.source_sha256,
                "definitions": tree(args.definitions) if args.definitions else None,
            }
        else:
            kw = {"name": args.application, "mcp": args.mcp_check or args.mcp_execution}
        contents = subject.proposal(frozen, args.freeze_sha256, command, time.time_ns(), **kw)
        write(args.out, contents)
        record = contents["proposal.json"]
        return {
            "proposalSha256": digest(record),
            "scopeSha256": parse(record)["scopeSha256"],
            "sdkSha256": parse(record)["sdkSha256"],
            "status": "UNREVIEWED",
            "grant": None,
        }
    proposed = tree(args.proposal)
    decisions = tree(args.votes)
    audit = command == "audit"
    if audit:
        sealed = tree(args.package)
        need(digest(sealed["plan.json"]) == args.plan_sha256, "wrong operator plan")
        now = parse(sealed["plan.json"])["frozenAtNs"]
    else:
        now = time.time_ns()
    result = subject.seal(
        proposed,
        args.proposal_sha256,
        frozen,
        args.freeze_sha256,
        decisions,
        args.votes_sha256,
        now,
    )
    if audit:
        need(sealed == result, "changed sealed package")
    else:
        write(args.out, result)
    doc = parse(result["plan.json"])
    return {
        "planSha256": digest(result["plan.json"]),
        "mode": doc["mode"],
        "scopeSha256": doc["scopeSha256"],
        "reviewSha256": doc["reviewSha256"],
        "assessment": doc["assessment"],
        "grant": None,
    }


def parser():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    subcommands = cli.add_subparsers(dest="command", required=True)
    for name in (
        "digest",
        "collect",
        "freeze",
        "development",
        "supplied",
        "project",
        "seal",
        "audit",
    ):
        cmd = subcommands.add_parser(name, allow_abbrev=False)
        if name == "digest":
            cmd.add_argument("--input", required=True, type=path)
            continue
        if name != "audit":
            cmd.add_argument("--out", required=True, type=path)
        if name == "collect":
            cmd.add_argument("--measurement", required=True, type=path)
            continue
        if name == "freeze":
            cmd.add_argument("--oracle", required=True, type=path)
            continue
        cmd.add_argument("--frozen", required=True, type=path)
        cmd.add_argument("--freeze-sha256", required=True, type=pin)
        if name in ("development", "supplied"):
            cmd.add_argument("--application", required=True, type=session.application)
            cmd.set_defaults(mcp_check=False, mcp_execution=False)
            cmd.add_argument(
                "--mcp-check" if name == "development" else "--mcp-execution", action="store_true"
            )
        if name == "project":
            cmd.add_argument("--measurement", required=True, type=path)
            cmd.add_argument("--measurement-sha256", required=True, type=pin)
            cmd.add_argument("--prior", required=True, type=path)
            cmd.add_argument("--prior-sha256", required=True, type=pin)
            cmd.add_argument("--source-sha256", required=True, type=pin)
            cmd.add_argument("--definitions", type=path)
        if name in ("seal", "audit"):
            for key in ("proposal", "votes"):
                cmd.add_argument("--" + key, required=True, type=path)
                cmd.add_argument("--" + key + "-sha256", required=True, type=pin)
        if name == "audit":
            cmd.add_argument("--package", required=True, type=path)
            cmd.add_argument("--plan-sha256", required=True, type=pin)
    return cli


if __name__ == "__main__":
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
    ) as err:
        print(
            encode(
                {"decision": "REFUSED", "grant": None, "reason": str(err), "stage": args.command}
            ).decode(),
            end="",
            file=sys.stderr,
        )
        raise SystemExit(3)
    print(encode(result).decode(), end="")
