"""Freeze and issue the single T13 session and a distinct model-free T14.

Offline operator only. This command neither starts a participant nor updates
a remote ref. The external operator authenticates the requested digests and
the identities of the reviewers before registering an execution ticket.
"""

import argparse
import os
import secrets
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(HERE / "t13")]
import authority as auth
from overlay import BASE, json_bytes, load, manifest, pins, policies, predecessor
from overlay import HERE as ADAPTER
from storage import tree

from toolchain.ci.admission import git, object_id
from toolchain.trials import archive, campaign, endpoint, enrollment, exercise, measure, submit
from toolchain.trials.channel import (
    PIN,
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.files import fingerprint

LIMITS = {"activeSeconds": 7200, "iterations": 30, "toolCalls": 400}
STAGE = {"freeze": "t13-freeze", "session": "t13", "replay": "t13-replay"}
CELL = "T13"


def recorded(path, expected):
    raw = campaign.file(path)
    require(digest(raw) == expected, "different externally recorded hash")
    return decode(raw)


def roster(previous):
    """Include every earlier issuance even if the worker never started."""
    flow = git("rev-list", "--first-parent", object_id(previous), "--", submit.POLICY)
    for commit in flow.decode().splitlines():
        raw = git("show", object_id(commit) + ":" + submit.POLICY)
        ticket = decode(raw)
        require(
            ticket["format"] == "proven.trials.v1" and canonical(ticket) == raw,
            "opaque history",
        )
        for cfg in ticket["trials"].values():
            if cfg["task"] == CELL:
                require(cfg["profile"] in STAGE.values(), "unexpected T13 scope")
                yield cfg


def unique(old, config):
    started = [v for v in old if v["profile"] == "t13"]
    if config["profile"] == "t13-replay":
        require(
            len(started) == 1
            and all(
                started[0][key] == config[key]
                for key in (
                    "policySha256",
                    "reviewSha256",
                    "subjectSha256",
                    "approvalPath",
                    "sdk",
                    "budget",
                )
            ),
            "replay without a unique matching original",
        )
    else:
        require(not started, "a T13 assignment has already been issued")


def baseline(path, sdk, pin):
    prereq = tree(path / "prerequisites")
    repo = {key: campaign.file(REPO / key) for key in auth.REFERENCES}
    for key in (*auth.CHECKERS, ADAPTER.rstrip("/")):
        repo.update({key + "/" + k: v for k, v in tree(REPO / key).items()})
    base = tree(REPO / BASE)
    subject = auth.subject(prereq, repo, base)
    require(
        digest(prereq["subject.json"]) == pin
        and sdk["format"] == "proven.operator.sdk.v1"
        and sdk["signed"] is True
        and sdk["identity"]["revision"] == subject["revision"]
        and all(
            sdk[k] == subject[k]
            for k in ("sdkLockSha256", "cliSha256", "operatorSha256")
        ),
        "unrelated qualification or SDK",
    )
    return repo, base, prereq, subject


def envelope(policy_path, sdk, inputs, pin):
    repo, base, prereq, subject = inputs
    raw = campaign.file(policy_path / "policy.json")
    policy = load(raw)
    training = auth.public(repo)
    require(
        digest(raw) == pin
        and json_bytes(policy) == raw
        and tree(policy_path / "public") == training
        and policy
        == {
            "format": "proven.t13.policy.v1",
            "subject": subject,
            "inputs": pins(repo),
            "prerequisites": pins(prereq),
            "intentSha256": digest(repo[auth.INTENT]),
            "public": pins(training),
            "manifestSha256": digest(manifest(repo, base)),
            "sdkRevision": sdk["identity"]["revision"],
            "image": sdk["identity"]["image"],
            "standalonePredecessor": pins(predecessor(repo, base)),
            "defaultPolicy": pins(policies(base, False)),
            "extraPredicatePolicy": pins(policies(base, True)),
            "trial": {
                "attempts": 1,
                "combinedCheckProve": 30,
                "minutes": 120,
                "exclude": "CI_QUEUE_ONLY",
            },
        },
        "different overlay, SDK or participant materials",
    )
    return training


def materials(client, base, public_files):
    # The approved brief is the entire prompt. B16 lives next to the project,
    # never inside the measured application. No evaluator or extra docs.
    training = {k: v.decode() for k, v in public_files.items() if k != "TASK.md"}
    pack, harness = campaign.materials(
        client, CELL, {}, training, {}, public_files["TASK.md"].decode()
    )
    pack["application"] = {k: v.decode() for k, v in base.items()}
    require(fingerprint(pack["application"]) == pins(base), "changed baseline snapshot")
    return pack, {**harness, "pack": identity(pack)}


def session_spec(cfg):
    client = cfg["client"]
    return {
        "format": 1,
        "repetitions": 1,
        "budget": cfg["budget"],
        "fixed": {
            "model": client["model"],
            "reasoning": client["reasoning"],
            "sdk": identity(cfg["sdk"]),
            "controller": cfg["source"],
            "client": identity(client),
        },
        "tasks": {
            CELL: {
                key: cfg[key]
                for key in ("subjectSha256", "policySha256", "reviewSha256")
            }
        },
    }


def register_session(config, base, training, binary, link, target):
    pack, client = materials(campaign.runtime(binary, link), base, training)
    cfg = {**config, "client": client}
    measure.client_metadata(cfg, binary, link, pack)
    spec = session_spec(cfg)
    cfg["protocolSha256"] = identity(spec)
    schedule = {
        "format": campaign.SCHEME,
        "protocol": spec,
        "chart": {
            "protocolSha256": identity(spec),
            "order": [{"id": CELL, "task": CELL, "arm": CELL}],
        },
        "createdAtNs": time.time_ns(),
        "group": "extension",
        "source": cfg["source"],
        "cells": {CELL: cfg},
    }
    write_once(target / "packs/T13.json", public(pack))
    write_once(target / "schedule.json", public(schedule))
    return cfg, identity(schedule)


def original(path, cfg, base, original_pin, prior):
    area = path / "original"
    raw = tree(area)
    row = load(raw["receipt.json"])
    proj = load(raw["projection.json"])
    diff = {k[5:]: v for k, v in raw.items() if k.startswith("diff/")}
    first = next(v for v in prior if v["profile"] == "t13")
    merged = base | diff
    require(
        set(raw) == {"receipt.json", "projection.json", *("diff/" + k for k in diff)}
        and diff
        and digest(raw["receipt.json"]) == original_pin
        and row["format"] == "proven.t13.receipt.v1"
        and row["mode"] == "issue"
        and row["trialId"] == first["trial"] != cfg["trial"]
        and row["readOnlyBase"] is False
        and row["training"] == {}
        and row["policySha256"] == cfg["policySha256"]
        and row["reviewSha256"] == cfg["reviewSha256"]
        and digest(raw["projection.json"]) == row["projectionSha256"]
        and proj["diff"] == pins(diff)
        and proj["candidate"] == pins(merged)
        and proj["base"] == pins(base),
        "substituted or non-participant source",
    )
    return {k: v.decode() for k, v in merged.items()}


def register(args):
    source = object_id(args.source)
    require(
        git("rev-parse", "HEAD").decode().strip() == source
        and not git("status", "--porcelain", "--untracked-files=all"),
        "use an independent clean checkout of the reviewed controller",
    )
    sdk = recorded(args.sdk, args.sdk_sha256)
    folder = campaign.safe(REPO / args.approval)
    require(
        folder.is_relative_to(REPO / "docs/trials")
        and folder.relative_to(REPO).as_posix() == args.approval,
        "approval path outside reviewed trial registrations",
    )
    inputs = baseline(folder, sdk, args.subject_sha256)
    cfg = {
        "format": campaign.CELL,
        "task": CELL,
        "arm": CELL,
        "start": "supplied",
        "project": "inventory",
        "source": source,
        "trial": secrets.token_hex(16),
        "budget": LIMITS,
        "commandSeconds": 5400,
        "profile": STAGE[args.action],
        "sdk": sdk,
        "approvalPath": args.approval,
        "subjectSha256": args.subject_sha256,
    }
    if args.action != "freeze":
        training = envelope(folder / "policy", sdk, inputs, args.policy_sha256)
        auth.review(
            folder / "review", args.review_sha256, args.policy_sha256, time.time_ns()
        )
        cfg.update(policySha256=args.policy_sha256, reviewSha256=args.review_sha256)
    endpoint.fixed(cfg)
    previous = enrollment.prior_extension(args.previous, cfg)
    unique(previous, cfg)
    target = campaign.fresh(args.out.absolute())
    extra = {}
    if args.action == "session":
        cfg, extra["scheduleSha256"] = register_session(
            cfg, inputs[1], training, args.binary, args.link, target
        )
    elif args.action == "replay":
        files = original(folder, cfg, inputs[1], args.original_sha256, previous)
        cfg.update(
            format=exercise.CONTROL,
            exercise="reproduction",
            originalSha256=args.original_sha256,
            exerciseInputs=identity(files),
        )
        write_once(target / "files.json", public(files))
    ticket = submit.register(source, args.previous, [cfg])
    require(ticket["assignment"]["trials"] == {cfg["trial"]: cfg}, "different ticket")
    write_once(target / "ticket.json", public(ticket))
    return {
        **extra,
        "ticketSha256": identity(ticket),
        "control": ticket["control"],
        "trial": cfg["trial"],
    }


def import_measurement(args):
    """Export a reviewed policy or original receipt directly from a pinned, expanded archive."""
    root = campaign.safe(args.archive)
    result = recorded(root / "authenticated.json", args.authenticated_sha256)
    folder = root / "review"
    members = archive.files(folder)
    require(
        members.pop("checksums.txt") == result["manifest"]
        and members == archive.entries(campaign.file(folder / "checksums.txt")),
        "substituted worker evidence",
    )
    source = archive.read(folder / "evidence/source.json")
    cfg = source["assignment"]
    require(
        result["format"] == "proven.trial.archive.v1"
        and result["assignment"] == identity(cfg)
        and cfg["task"] == cfg["arm"] == CELL
        and cfg["sdk"]["signed"] is True
        and result["acquisition"]["worker"]["conclusion"] == "success"
        and cfg["budget"] == LIMITS,
        "unexpected participant or decision",
    )
    op = folder / "state/operator"
    if args.action == "proposal":
        freeze = decode(campaign.file(folder / "evidence/freeze.stdout"))
        require(
            result["candidate"] is None
            and cfg["profile"] == "t13-freeze"
            and freeze["exit"] == 0
            and freeze["decision"] == "UNREVIEWED"
            and freeze["grant"] is None,
            "expected unreviewed freeze only",
        )
        data = tree(op / "policy")
        expected = freeze["policySha256"]
        require(
            digest(data["policy.json"]) == expected
            and pins({k[7:]: v for k, v in data.items() if k.startswith("public/")})
            == load(data["policy.json"])["public"],
            "incomplete proposal",
        )
        extra = {"policySha256": expected, "grant": None}
    else:
        candidate = result["candidate"]
        require(
            cfg["profile"] == "t13"
            and candidate["trial"] == cfg["trial"]
            and result["client"]["cell"] == CELL
            and "preparation" in result
            and candidate["state"] == "submitted"
            and candidate["iterations"] <= LIMITS["iterations"]
            and candidate["elapsedNs"] <= LIMITS["activeSeconds"] * 10**9
            and PIN.fullmatch(args.snapshot),
            "unaccepted measurement",
        )
        issued = op / "issued" / args.snapshot
        raw = campaign.file(issued / "receipt.json")
        receipt = load(raw)
        projection = campaign.file(issued / "projection.json")
        diff = tree(issued / "diff")
        base = tree(op / "base")
        submitted = base | diff
        require(
            sha_inputs(submitted) == candidate["source"]
            and identity(pins(submitted)) == args.snapshot
            and receipt["mode"] == "issue"
            and receipt["trialId"] == cfg["trial"]
            and receipt["readOnlyBase"] is False
            and receipt["training"] == {}
            and receipt["policySha256"] == cfg["policySha256"]
            and receipt["reviewSha256"] == cfg["reviewSha256"]
            and digest(projection) == receipt["projectionSha256"]
            and load(projection)["diff"] == pins(diff),
            "issued projection differs from final submitted workspace",
        )
        data = {
            "projection.json": projection,
            "receipt.json": raw,
            **{"diff/" + k: v for k, v in diff.items()},
        }
        extra = {"originalSha256": digest(raw), "projectionSha256": digest(projection)}
    target = campaign.fresh(args.out.absolute())
    for name, value in data.items():
        write_once(target / name, value)
    require(data == tree(target), "incomplete registration")
    return {
        **extra,
        "trial": cfg["trial"],
        "authenticatedSha256": args.authenticated_sha256,
        "control": result["acquisition"]["control"],
    }


def sha_inputs(inputs):
    return identity({k: v.decode("utf-8") for k, v in inputs.items()})


def seal(args):
    """Combine the three independently authenticated positive decisions verbatim."""
    votes = {}
    names = {
        "domainOwner": "owner",
        "executionReviewer": "execution",
        "verificationReviewer": "verification",
    }
    for role, name in names.items():
        path = getattr(args, name)
        expected = getattr(args, name + "_sha256")
        raw = campaign.file(path)
        fields = [
            s.split("=", 1)[1]
            for s in raw.decode().splitlines()
            if s.startswith("reviewer=")
        ]
        require(
            len(fields) == 1 and digest(raw) == expected,
            "wrong approval text or identity",
        )
        votes[role] = (name + ".txt", raw, fields[0])
    now = time.time_ns()
    record = {
        "format": "proven.t13.authorization.v1",
        "policySha256": args.policy_sha256,
        "reviewedAtNs": now,
        "frozenAtNs": time.time_ns(),
        **{
            role: {"reviewer": person, "evidence": name, "sha256": digest(raw)}
            for role, (name, raw, person) in votes.items()
        },
    }
    require(
        len({v[2].casefold() for v in votes.values()}) == 3
        and PIN.fullmatch(args.policy_sha256),
        "three distinct identities and a pinned policy are required",
    )
    target = campaign.fresh(args.out.absolute())
    for name, raw, _ in votes.values():
        write_once(target / name, raw)
    body = json_bytes(record)
    write_once(target / "review.json", body)
    require(
        auth.review(target, digest(body), args.policy_sha256, time.time_ns()) == record,
        "review mismatch",
    )
    return {"reviewSha256": digest(body), "policySha256": args.policy_sha256}


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = cli.add_subparsers(dest="action", required=True)
    for action in (*STAGE, "proposal", "original", "seal"):
        cmd = group.add_parser(action, allow_abbrev=False)
        cmd.add_argument("--out", required=True, type=Path)
        if action in STAGE:
            cmd.add_argument("--sdk", required=True, type=Path)
            for k in ("sdk-sha256", "source", "previous", "approval", "subject-sha256"):
                cmd.add_argument("--" + k, required=True)
            if action != "freeze":
                for k in ("policy-sha256", "review-sha256"):
                    cmd.add_argument("--" + k, required=True)
            if action == "session":
                for k in ("binary", "link"):
                    cmd.add_argument("--" + k, type=Path, required=True)
            if action == "replay":
                cmd.add_argument("--original-sha256", required=True)
            cmd.set_defaults(handler=register)
        elif action == "seal":
            cmd.add_argument("--policy-sha256", required=True)
            for k in ("owner", "execution", "verification"):
                cmd.add_argument("--" + k, type=Path, required=True)
                cmd.add_argument("--" + k + "-sha256", required=True)
            cmd.set_defaults(handler=seal)
        else:
            cmd.add_argument("--archive", required=True, type=Path)
            cmd.add_argument("--authenticated-sha256", required=True)
            if action == "original":
                cmd.add_argument("--snapshot", required=True)
            cmd.set_defaults(handler=import_measurement)
    args = cli.parse_args()
    os.umask(0o077)
    sys.stdout.buffer.write(canonical(args.handler(args)))


if __name__ == "__main__":
    main()
