"""Freeze and issue one measured experiment. Never invokes a model or updates a remote ref."""

from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(REPO / "tests/trials")]
import protocol

from toolchain.ci.admission import git
from toolchain.trials import measure, submit, warm
from toolchain.trials.briefs import freeze as briefs
from toolchain.trials.briefs.data import PROJECTS, START
from toolchain.trials.channel import (
    OID,
    PIN,
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.files import ENTRY, SKILLS, fingerprint, snapshot, visible

PREP = HERE / "general/prepare.py"
BUDGET = {"activeSeconds": 9000, "iterations": 40, "toolCalls": 250}
VOTING = {"activeSeconds": 15900, "iterations": 65, "toolCalls": 400}
WRITTEN = {"AI03", "AI07"}
FIXED = {"AI04", "AI05", "AI08", "AI10"}
PUBLIC = (
    "docs/sdk/USER-GUIDE.md",
    "docs/sdk/ADDITIONS.md",
    "framework/GENERALITY.md",
    "framework/specs/Generality.antt",
)
METHOD = "docs/trials/experiment.md"
CELL = "proven.study.cell.v1"
SCHEME = "proven.study.schedule.v1"
HOST = "proven.model-session.v1"


def run(path, *args):
    raw = subprocess.check_output([sys.executable, "-IB", path, *args], cwd=REPO)
    if path == HERE / "general/starter.py":
        label, checksum = raw.decode().strip().split()
        require(label == "UNREVIEWED" and PIN.fullmatch(checksum), "starter review")
        return checksum
    return decode(raw)


def safe(path):
    item = Path(path).absolute()
    require(item == item.resolve(strict=True), "indirect input")
    return item


def file(path):
    target = safe(path)
    require(target.is_file() and target.stat().st_nlink == 1, "not a unique file")
    return target.read_bytes()


def fresh(target):
    require(target.absolute() == safe(target.parent) / target.name, "indirect output")
    target.mkdir(mode=0o700)
    return target


def tasks(group):
    return ["G7"] if group == "voting" else list(protocol.TASKS)


def assessment(task, original):
    key = "evidence/rubric.json" if task in WRITTEN else "criteria.json"
    require(key in original, "missing frozen criteria for " + task)
    return digest(original[key])


def capture(args):
    """Match the signed SDK and immutable materials before asking the reviewers."""
    source = safe(args.installed)
    sdk = file(args.sdk)
    require(
        digest(sdk) == args.sdk_sha256 and decode(sdk)["signed"] is True, "SDK anchor"
    )
    target = fresh(args.out)
    groups = tasks(args.group)
    if "AI08" in groups:
        run(
            HERE / "general/starter.py",
            "--input",
            source,
            "--lock",
            args.lock,
            "--lock-sha256",
            decode(sdk)["sdkLockSha256"],
            "--project",
            "study-ai08",
            "--out",
            target / "starter",
        )
    starter = source / "examples/hello"
    rows = {}
    for task in groups:
        dst = fresh(target / task)
        mode = START[task]
        options = [
            "--sdk",
            safe(args.sdk),
            "--starter",
            starter,
            "--lock",
            safe(args.lock),
        ]
        if task == "AI08":
            options.extend(["--base", starter, "--definitions", target / "starter"])
        elif mode == "supplied":
            options.extend(["--base", REPO / "tests/trials/starting" / PROJECTS[task]])
        record = run(
            HERE / "briefs/freeze.py", "stage", task, *options, "--out", dst / "oracle"
        )
        write_once(dst / "oracle.json", canonical(record))
        if mode == "written":
            rows[task] = record
            continue
        ready = run(PREP, "freeze", "--oracle", dst / "oracle", "--out", dst / "frozen")
        write_once(dst / "freeze.json", canonical(ready))
        method = "supplied" if task in FIXED else "development"
        options = []
        if task not in ("G7", "AI08"):
            options.append("--mcp-execution" if task in FIXED else "--mcp-check")
        row = run(
            PREP,
            method,
            "--frozen",
            dst / "frozen",
            "--freeze-sha256",
            ready["freezeSha256"],
            "--application",
            PROJECTS[task],
            *options,
            "--out",
            dst / "pre",
        )
        require(
            row["status"] == "UNREVIEWED" and row["grant"] is None,
            "premature authorization",
        )
        write_once(dst / "proposal.json", canonical(row))
        rows[task] = row
    summary = {
        "format": "proven.proposals.v1",
        "group": args.group,
        "sdkSha256": args.sdk_sha256,
        "inputs": rows,
        "grant": None,
    }
    write_once(target / "proposals.json", canonical(summary))
    return {"proposalsSha256": identity(summary), "grant": None}


def decision_arguments(area):
    return [
        "--frozen",
        area / "frozen",
        "--freeze-sha256",
        digest(file(area / "frozen/freeze.json")),
        "--proposal",
        area / "pre",
        "--proposal-sha256",
        digest(file(area / "pre/proposal.json")),
        "--votes",
        area / "votes",
        "--votes-sha256",
        run(PREP, "digest", "--input", area / "votes")["sha256"],
    ]


def seal(args):
    """Package external affirmative votes, without issuing any application grant."""
    base = safe(args.prepared)
    summary = file(base / "proposals.json")
    require(digest(summary) == args.proposals_sha256, "staging inputs")
    rows = {}
    for task, row in decode(summary)["inputs"].items():
        if task in WRITTEN:
            continue
        area = base / task
        require(
            digest(file(area / "pre/proposal.json")) == row["proposalSha256"],
            "other subject",
        )
        out = area / "prior"
        record = run(PREP, "seal", *decision_arguments(area), "--out", out)
        write_once(area / "seal.json", canonical(record))
        rows[task] = record
    # Export only the review, scope and plan that the external worker needs.
    target = fresh(args.out)
    for task, row in rows.items():
        area = base / task / "prior"
        files = briefs.tree(area)
        for name, blob in files.items():
            if name.startswith(("scope/", "review/")) or name == "plan.json":
                write_once(target / task / name, blob)
    result = {
        "format": "proven.approved.study.v1",
        "proposalsSha256": args.proposals_sha256,
        "tasks": rows,
    }
    write_once(target / "reviews.json", canonical(result))
    return {"reviewsSha256": identity(result), "grant": None}


def review(area, registered, task):
    subject = registered / task
    checks = decode(file(registered / "reviews.json"))["tasks"][task]
    args = decision_arguments(area)
    row = run(
        PREP,
        "audit",
        *args,
        "--package",
        area / "prior",
        "--plan-sha256",
        checks["planSha256"],
    )
    require(row == checks, "approved project policy differs from review")
    inspected = briefs.tree(area / "prior")
    require(
        briefs.tree(subject)
        == {
            k: v
            for k, v in inspected.items()
            if k.startswith(("scope/", "review/")) or k == "plan.json"
        },
        "changed external authorization",
    )
    plan = decode(inspected["plan.json"])
    require(
        plan["assessment"] == "NOT_ASSESSED"
        and plan["grant"] is None
        and plan["task"] == task
        and plan["project"] == PROJECTS[task],
        "expected an unevaluated plan",
    )
    return {
        "scopeSha256": plan["scopeSha256"],
        "reviewSha256": plan["reviewSha256"],
        "freezeSha256": plan["freezeSha256"],
        "planSha256": checks["planSha256"],
        "approvalPath": subject.relative_to(REPO).as_posix(),
    }


def runtime(binary, link):
    binary, link = safe(binary), safe(link)
    return {
        "format": HOST,
        "model": "gpt-6.3-astra",
        "reasoning": "high",
        "binary": measure.isolation.sha(binary),
        "link": measure.isolation.sha(link),
        "host": measure.isolation.sha(safe(binary.with_name("codex-code-mode-host"))),
        "version": subprocess.check_output([binary, "--version"], env={}, timeout=20)
        .decode()
        .strip(),
    }


def materials(source, arm, base, training, documentation, prompt):
    # A and B have identical shell access. C adds only the registered local MCP.
    require(arm in ("A", "B", "C", "G7", "T13"), "unrecognized arm")
    require(
        all(base.get(name) == text for name, text in training.items())
        if base
        else True,
        "supplied project lost a protected instruction",
    )
    require(
        training["AGENTS.md"] == training["CLAUDE.md"]
        and all(p in ENTRY or p.startswith(SKILLS) for p in training),
        "training substitution",
    )
    allowed = visible(training, arm)
    pack = {
        "application": base,
        "instructions": allowed,
        "docs": documentation,
        "prompt": prompt,
    }
    permissions = measure.isolation.config(source["reasoning"], arm == "C")
    return pack, {
        **source,
        "permissions": digest(permissions.encode()),
        "pack": identity(pack),
    }


def delivery(task, arm, duration):
    public_brief = briefs.public(task, arm).decode()
    env = file(REPO / "docs/trials/environment.md").decode().strip()
    return (
        public_brief.rstrip()
        + "\n\n"
        + env
        + "\n\nActive time limit in seconds: "
        + str(duration)
        + ".\n"
    )


def observed(project):
    return {k: v for k, v in project.items() if k in ENTRY or k.startswith(SKILLS)}


def cache_condition(sdk):
    return identity(
        {
            "sdk": identity(sdk),
            "userCache": "empty",
            "job": "new-github-hosted-x64",
            "preparationSha256": warm.POLICY,
        }
    )


def verify_preparation(doc):
    """Reject preparation drift anywhere in the schedule, including later slices."""
    spec, roster = doc["protocol"], doc["cells"]
    marker = warm.controller(REPO)
    require(
        digest(git("show", doc["source"] + ":" + warm.MARKER)) == marker
        and set(spec["tasks"]) == set(tasks(doc["group"]))
        and set(roster) == {cell["id"] for cell in doc["chart"]["order"]},
        "different preparation policy or incomplete roster",
    )
    for cell in doc["chart"]["order"]:
        cfg = roster[cell["id"]]
        require(
            cfg["format"] == CELL
            and cfg["source"] == doc["source"]
            and cfg["task"] == cell["task"]
            and cfg["arm"] == cell["arm"]
            and cfg["protocolSha256"] == doc["chart"]["protocolSha256"]
            and warm.enabled(cfg, marker)
            and identity(cfg["sdk"]) == spec["fixed"]["sdk"]
            and spec["tasks"][cfg["task"]]["cache"] == cache_condition(cfg["sdk"]),
            "unmatched signed SDK preparation",
        )


def launch(args):
    """Bind all matched clients and briefs at once. Re-ordering requires another reviewed run."""
    root = safe(args.prepared)
    registered = safe(args.registered)
    source = git("rev-parse", "HEAD").decode().strip()
    require(
        OID.fullmatch(source)
        and not git("status", "--porcelain", "--untracked-files=all"),
        "use an isolated clean checkout",
    )
    require(
        registered.is_relative_to(REPO / "docs/trials")
        and digest(file(registered / "reviews.json")) == args.reviews_sha256,
        "review package",
    )
    reviews = decode(file(registered / "reviews.json"))
    proposals = file(root / "proposals.json")
    require(digest(proposals) == reviews["proposalsSha256"], "different study")
    meta = decode(proposals)
    group = meta["group"]
    require(
        group in ("voting", "benchmark") and set(tasks(group)) == set(meta["inputs"]),
        "incomplete schedule",
    )
    sdk = decode(file(args.sdk))
    require(identity(sdk) == meta["sdkSha256"] and sdk["signed"] is True, "signed SDK")
    from toolchain.trials import enrollment

    enrollment.permit(sdk)
    starter = snapshot(safe(args.starter))
    docs = {Path(key).name: file(REPO / key).decode() for key in PUBLIC}
    client = runtime(args.binary, args.link)
    permissions = {
        a: digest(measure.isolation.config(client["reasoning"], a == "C").encode())
        for a in protocol.ARMS
    }
    require(permissions["A"] == permissions["B"] != permissions["C"], "arm isolation")
    fixed = {
        "model": client["model"],
        "reasoning": client["reasoning"],
        "controller": identity(
            {"source": source, "tree": git("rev-parse", "HEAD^{tree}").decode().strip()}
        ),
        "client": identity(client),
        "sdk": identity(sdk),
        "permissions": identity(permissions),
        "protocol": digest(file(REPO / "tests/trials/protocol.py")),
        "interruptionRules": digest(file(REPO / METHOD)),
    }
    protocol_seed = args.seed
    require(PIN.fullmatch(protocol_seed), "randomization seed")
    protocol_budget = VOTING if group == "voting" else BUDGET
    target = fresh(args.out)
    table, row_inputs = {}, {}
    frozen, raw = briefs.validate()
    for task in tasks(group):
        area = root / task
        approved = {} if task in WRITTEN else review(area, registered, task)
        original = briefs.tree(area / "oracle")
        expected = decode(file(area / "oracle.json"))["inputsSha256"]
        briefs.audit(task, original, frozen, raw, expected)
        require(decode(original["sdk.json"]) == sdk, "mixed SDK")
        base = {k: v.decode() for k, v in briefs.sub(original, "base/").items()}
        training = observed(starter)
        require((START[task] == "supplied") == bool(base), "initial snapshot")
        if task not in WRITTEN:
            require(
                briefs.tree(area / "frozen/inputs") == original, "unrelated task inputs"
            )
            premise = (
                observed(base)
                if base
                else {
                    k: v.decode() for k, v in briefs.sub(original, "training/").items()
                }
            )
            require(premise == training, "project instructions disagree")
        policy = "starter" if task in WRITTEN else "operator"
        row_inputs[task] = {
            "brief": digest(original["brief.md"]),
            "oracle": expected,
            "initial": identity(fingerprint(base)),
            "criteria": assessment(task, original),
            "policy": identity({"mode": policy, "authorization": approved}),
            "cache": cache_condition(sdk),
            "instructions": identity(
                {
                    "docs": docs,
                    "common": observed(visible(training, "A")),
                    "environment": digest(file(REPO / "docs/trials/environment.md")),
                }
            ),
            "review": args.reviews_sha256,
        }
        for arm in ["G7"] if task == "G7" else protocol.ARMS:
            cell = task if arm == "G7" else task + "-" + arm
            pack, harness = materials(
                client,
                arm,
                base,
                training,
                docs,
                delivery(task, arm, protocol_budget["activeSeconds"]),
            )
            cfg = {
                **approved,
                **warm.policy(),
                "format": CELL,
                "task": task,
                "project": PROJECTS[task],
                "arm": arm,
                "start": "supplied" if base else "empty",
                "profile": policy,
                "commandSeconds": 5400,
                "budget": protocol_budget,
                "sdk": sdk,
                "client": harness,
                "trial": secrets.token_hex(16),
                "source": source,
            }
            if task in ("AI02", "AI04", "AI06"):
                from toolchain.trials import predecessor

                cfg["predecessor"] = predecessor.project(base)
            measure.client_metadata(cfg, args.binary, args.link, pack)
            write_once(target / "packs" / (cell + ".json"), public(pack))
            table[cell] = cfg
    spec = {
        "format": 1,
        "seed": protocol_seed,
        "fixed": fixed,
        "repetitions": 1,
        "tasks": row_inputs,
        "budget": protocol_budget,
    }
    chart = (
        protocol.chart(spec)
        if group == "benchmark"
        else {
            "protocolSha256": identity(spec),
            "order": [{"id": "G7", "task": "G7", "arm": "G7"}],
        }
    )
    for cell in chart["order"]:
        table[cell["id"]]["protocolSha256"] = chart["protocolSha256"]
    doc = {
        "format": SCHEME,
        "protocol": spec,
        "chart": chart,
        "createdAtNs": time.time_ns(),
        "group": group,
        "source": source,
        "cells": table,
    }
    verify_preparation(doc)
    write_once(target / "schedule.json", public(doc))
    return {
        "scheduleSha256": identity(doc),
        "group": group,
        "count": len(table),
        "source": source,
    }


def selection(doc, first, count):
    require(
        doc["format"] == SCHEME
        and 0 <= first
        and 1 <= count <= 8
        and first + count <= len(doc["cells"]),
        "invalid batch boundaries",
    )
    chart = doc["chart"]
    require(
        chart["protocolSha256"] == identity(doc["protocol"])
        and (
            chart == protocol.chart(doc["protocol"])
            if doc["group"] == "benchmark"
            else doc["group"] == "voting"
            and chart["order"] == [{"id": "G7", "task": "G7", "arm": "G7"}]
        ),
        "changed ordering",
    )
    chosen = [cell["id"] for cell in chart["order"][first : first + count]]
    require(len(chosen) == count and len(set(chosen)) == count, "invalid schedule")
    return [doc["cells"][name] for name in chosen]


def match_registration(doc, previous):
    from toolchain.trials import enrollment, registration

    published = [
        row["chart"]
        for _, row in enrollment.sequence(previous)
        if row["format"] == registration.MARKER
        and row["chart"]["group"] == doc["group"]
    ]
    require(published == [registration.projected(doc)], "different registered schedule")


def batch(args):
    path = safe(args.schedule)
    raw = file(path)
    require(digest(raw) == args.schedule_sha256, "study inputs differ")
    doc = decode(raw)
    configs = selection(doc, args.offset, args.count)
    require(
        doc["source"] == git("rev-parse", "HEAD").decode().strip(),
        "different controller revision",
    )
    verify_preparation(doc)
    match_registration(doc, args.previous)
    group = submit.register(doc["source"], args.previous, configs)
    write_once(args.out, public(group))
    return {"control": group["control"], "trials": list(group["assignment"]["trials"])}


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    options = cli.add_subparsers(dest="action", required=True)
    for name, fields in [
        ("capture", "sdk sdk_sha256 lock installed group out"),
        ("seal", "prepared proposals_sha256 out"),
        (
            "launch",
            "prepared registered reviews_sha256 sdk starter binary link seed out",
        ),
        ("batch", "schedule schedule_sha256 offset count previous out"),
    ]:
        cmd = options.add_parser(name, allow_abbrev=False)
        for field in fields.split():
            params = {"required": True}
            if field in ("count", "offset"):
                params["type"] = int
            elif field == "group":
                params["choices"] = ("benchmark", "voting")
            elif field not in ("seed", "previous") and not field.endswith("sha256"):
                params["type"] = lambda raw: Path(raw).absolute()
            cmd.add_argument("--" + field.replace("_", "-"), **params)
    args = cli.parse_args()
    action = {"capture": capture, "seal": seal, "launch": launch, "batch": batch}
    sys.stdout.buffer.write(canonical(action[args.action](args)))


if __name__ == "__main__":
    main()
