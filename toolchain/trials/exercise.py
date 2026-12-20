"""Verify the frozen starting fixtures or replay an independently approved submission.

There is no model process. The signed SDK runs via the same isolated hosted
controller and two-sided recording channel used for measured observations.
Never supplies an application body, proof or edited participant file.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain.ci.admission import git
from toolchain.trials import campaign, predecessor, submit, warm
from toolchain.trials.channel import (
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.client import Client
from toolchain.trials.files import create, snapshot

CONTROL = "proven.operator.exercise.v1"
INITIAL = {
    "AI04": {"returns-then-x-y-clause-least", "returns-clause-least"},
    "AI05": {"returns-then-n-eq99-clause-exact"},
}


def observed_command(client, args, expected=0, run=None):
    """Invoke only fixed operator commands and refuse a different layer, exit or subject."""
    packet = {
        "id": secrets.token_hex(16),
        "cwd": "/work" if args[0] == "new" else "/work/" + client.config["project"],
        "request": {"argv": [*args, "--json"]},
    }
    result = client.exchange(packet)
    answer = result["answer"]
    require(
        result["layer"] == "sdk" and answer["code"] == expected,
        "unexpected exercise result",
    )
    doc = decode(answer["stdout"].encode())
    require(doc["exit"] == expected, "inconsistent exit")
    if run is not None:
        require(run == doc["runId"] == result["runId"], "different run ID")
    return doc


def strict(client):
    observed_command(client, ["openapi", "--check"])
    record = observed_command(client, ["prove", "--strict"])
    run = record["runId"]
    require(run and run.startswith("p-"), "absent proof identity")
    observed_command(client, ["test", "--run-id", run], run=run)
    observed_command(client, ["mutate", "--run-id", run], run=run)
    observed_command(client, ["report", "--strict", "--run-id", run], run=run)
    return run


def goals(task, doc):
    diagnostics = doc["diagnostics"]
    require(
        len(diagnostics) == len(INITIAL[task])
        and all(
            row["phase"] == "proof" and row["code"] == "OPEN_GOAL" and row["exit"] == 4
            for row in diagnostics
        )
        and {row["goal"] for row in diagnostics} == INITIAL[task],
        "wrong rejection or incomplete attribution",
    )


def exercise(client):
    cfg = client.config
    task, role = cfg["task"], cfg["exercise"]
    if cfg["start"] == "empty":
        require(role == "starter", "cannot replay an absent submission")
        observed_command(client, ["new", cfg["project"]])
    if role == "starter" and task == "AI08":
        observed_command(client, ["describe"])
        return None
    if role == "starter" and task in INITIAL:
        goals(task, observed_command(client, ["check"], 4))
        return None
    observed_command(client, ["check"])
    if role == "starter" and task != "AI10":
        return None
    return strict(client)


def operate(config, files, folder):
    require(
        config["format"] == CONTROL
        and config["exercise"] in ("starter", "assessment", "reproduction")
        and config["profile"] in ("operator", "t13-replay")
        and config.get("client") is None
        and config["sdk"]["signed"] is True
        and identity(files) == config["exerciseInputs"]
        and bool(files) == (config["start"] == "supplied"),
        "wrong operator assignment",
    )
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    work = folder / "work"
    work.mkdir(mode=0o700)
    if files:
        create(work / config["project"], files)
    client = Client(config, folder, work)
    client.open()
    client.start()
    completed = False
    try:
        run = exercise(client)
        after = snapshot(client.project)
        if files:
            require(after == files, "changed immutable project")
        write_once(
            folder / "exercised.json",
            canonical(
                {
                    "role": config["exercise"],
                    "trial": config["trial"],
                    "assignment": identity(config),
                    "source": identity(after),
                    "runId": run,
                    "assessment": "NOT_ASSESSED",
                }
            ),
        )
        completed = True
    finally:
        if client.link.sequence % 2 == 0:
            client.finish("submitted" if completed else "infrastructure")


def seed(registration, pin, prepared, tasks):
    """Read only the checked initial snapshots and published scope registrations."""
    registry = campaign.safe(registration)
    manifest = campaign.file(registry / "reviews.json")
    require(
        digest(manifest) == pin and registry.is_relative_to(REPO / "docs/trials"),
        "approval mismatch",
    )
    folders = campaign.safe(prepared)
    meta = campaign.file(folders / "proposals.json")
    require(
        digest(meta) == decode(manifest)["proposalsSha256"], "different proposal roster"
    )
    source = git("rev-parse", "HEAD").decode().strip()
    require(
        not git(
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--",
            registry.relative_to(REPO).as_posix(),
        ),
        "uncommitted registration",
    )
    for task in tasks:
        require(
            task in decode(manifest)["tasks"] and task not in campaign.WRITTEN,
            "requested non-executable task",
        )
        area = folders / task
        approved = campaign.review(area, registry, task)
        sdk = decode(campaign.file(area / "oracle/sdk.json"))
        require(
            sdk["signed"] is True and identity(sdk) == decode(meta)["sdkSha256"],
            "different SDK",
        )
        supplied = campaign.START[task] == "supplied"
        files = snapshot(area / "oracle/base") if supplied else {}
        config = {
            **approved,
            **warm.policy(),
            "format": CONTROL,
            "exercise": "starter",
            "exerciseInputs": identity(files),
            "task": task,
            "arm": "G7" if task == "G7" else "B",
            "project": campaign.PROJECTS[task],
            "start": campaign.START[task],
            "profile": "operator",
            "commandSeconds": 5400,
            "budget": {"activeSeconds": 15900, "iterations": 8, "toolCalls": 16},
            "sdk": sdk,
            "source": source,
            "trial": secrets.token_hex(16),
        }
        if task in predecessor.TARGETS:
            config["predecessor"] = predecessor.project(files)
        yield config, files


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = cli.add_subparsers(dest="action", required=True)
    seed_cli = group.add_parser("seed")
    for key in ["registered", "prepared", "out"]:
        seed_cli.add_argument("--" + key, type=Path, required=True)
    for key in ["reviews-sha256", "previous"]:
        seed_cli.add_argument("--" + key, required=True)
    seed_cli.add_argument("--task", action="append", required=True)
    op = group.add_parser("run")
    for key in ["ticket", "files", "out"]:
        op.add_argument("--" + key, type=Path, required=True)
    for key in ["ticket-sha256", "trial"]:
        op.add_argument("--" + key, required=True)
    args = cli.parse_args()
    if args.action == "seed":
        require(len(set(args.task)) == len(args.task), "repeated subject")
        target = campaign.fresh(args.out)
        configs = []
        for config, files in seed(
            args.registered, args.reviews_sha256, args.prepared, args.task
        ):
            configs.append(config)
            write_once(target / (config["trial"] + ".json"), public(files))
        ticket = submit.register(configs[0]["source"], args.previous, configs)
        write_once(target / "ticket.json", public(ticket))
        print(ticket["control"], identity(ticket))
    else:
        raw = campaign.file(args.ticket)
        ticket = decode(raw)
        require(
            digest(raw) == args.ticket_sha256
            and identity(ticket["assignment"]) == ticket["sha256"],
            "different ticket",
        )
        config = ticket["assignment"]["trials"][args.trial]
        require(
            config["trial"] == args.trial
            and config["source"] == git("rev-parse", "HEAD").decode().strip(),
            "different trial or controller",
        )
        operate(config, decode(campaign.file(args.files)), args.out.absolute())


if __name__ == "__main__":
    main()
