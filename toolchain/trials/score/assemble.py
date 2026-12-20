"""Rebase authenticated observation links into a new ledger. No evaluation or discovery."""

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))

from inputs import (
    confirm,
    direct,
    encode,
    fields,
    identity,
    linked,
    local,
    path_of,
    pin,
    read,
    require,
    same,
    token,
    write,
)

WRITTEN = {"AI03", "AI07", "AI08"}
CELLS = {f"AI{i:02}-{arm}" for i in range(1, 11) for arm in "ABC"}


def remap(root, base, ref):
    """Use only the supplied reference and collection root, never adjacent files."""
    confirm(base, ref)
    target = path_of(base, ref)
    return {"path": target.relative_to(root).as_posix(), "sha256": ref["sha256"]}


def support(root, base, refs):
    require(type(refs) is dict, "expected support links")
    return {token(k): remap(root, base, ref) for k, ref in refs.items()}


def same_cell(record, cfg):
    require(
        all(record[k] == cfg[k] for k in ("trial", "task", "arm")),
        "foreign or substituted cell",
    )


def observation(root, base, cfg, driver, refs, post):
    if refs is None:
        return None
    fields(refs, "request result plan bundle reference")
    out = {k: remap(root, base, refs[k]) for k in ("request", "result", "plan")}
    req = linked(root, out["request"])
    same_cell(req, cfg)
    require(
        req["driverSha256"] == driver
        and req["planSha256"] == out["plan"]["sha256"]
        and req["sdkLockSha256"] == cfg["sdk"]["sdkLockSha256"]
        and linked(root, out["result"])["requestSha256"] == out["request"]["sha256"],
        "changed driver, SDK, evaluator request or plan",
    )
    out.update(bundle=None, reference=None)
    if cfg["task"] in WRITTEN:
        out["bundle"] = remap(root, base, refs["bundle"])
        require(
            post is None and req["evidenceSha256"] == out["bundle"]["sha256"],
            "foreign written evidence",
        )
    else:
        require(
            post and out["plan"] == post["plan"] and refs["bundle"] is None,
            "mixed native and written assessment",
        )
    if cfg["task"] == "AI10":
        pair = fields(refs["reference"], "comparison report strict")
        out["reference"] = support(root, base, pair)
    else:
        require(refs["reference"] is None, "foreign reference run")
    return out


def written(root, base, cfg, index, info, links):
    fields(info, "oracle support")
    cell = cfg["task"] + "-" + cfg["arm"]
    require(index == base / cell / "refs.json", "wrong written collection root")
    worker = linked(root, links["worker"])
    same_cell(worker, cfg)
    require(
        worker["format"] == "proven.written.acquisition.v1"
        and worker["workerSha256"] == links["receipt"]["sha256"]
        and worker["status"] == linked(root, links["receipt"])["status"],
        "different written controller receipt",
    )
    if info["oracle"] is None:
        require(links["testLog"] == links["receipt"], "missing written failure receipt")
    else:
        require(
            worker["requestSha256"] == info["oracle"]["request"]["sha256"],
            "different written request",
        )


def executable(root, base, cfg, info, links):
    fields(
        info,
        "format scope control ticketSha256 run trial task arm measurementSha256 "
        "planSha256 support stages status post oracle",
    )
    same_cell(info, cfg)
    require(
        info["format"] == "proven.assessment.collection.v1"
        and info["scope"] == "WORKER_EVIDENCE_ONLY"
        and info["status"] in {"OBSERVED", "UNAVAILABLE", "REFERENCE_ONLY"}
        and info["stages"].keys() in ({"primary"}, {"primary", "replay"}),
        "wrong assessment collection",
    )
    final = "replay" if "replay" in info["stages"] else "primary"
    stage = info["stages"][final]
    require(
        (cfg["task"] == "AI10" or final == "primary")
        and stage["status"] == info["status"],
        "different final observation",
    )
    if info["status"] == "UNAVAILABLE":
        require(info["post"] is info["oracle"] is None, "partial worker elevated")
    else:
        require(
            stage["post"] == info["post"]
            and stage["oracle"] == info["oracle"]
            and (info["oracle"] is None) == (info["status"] == "REFERENCE_ONLY"),
            "changed worker evidence",
        )
    # A primary failure can precede a scheduled replay. Preserve its original key.
    workers = [k for k in ("referenceWorker", "worker") if k in links]
    require(len(workers) == len(info["stages"]), "missing worker acquisition")
    for key in workers:
        worker = linked(root, links[key])
        role = "primary" if key == "referenceWorker" else final
        require(
            all(worker[k] == info[k] for k in ("trial", "control", "run"))
            and worker["role"] == role
            and worker["checksumsSha256"] == links[role + "Inventory"]["sha256"],
            "unrelated worker or inventory",
        )
    if info["post"] is None:
        return None
    post = fields(info["post"], "plan observation report strict")
    require(info["planSha256"] == post["plan"]["sha256"], "wrong post plan")
    return support(root, base, post)


def cell(root, cfg, driver, row):
    fields(row, "session archive incident assessment support")
    item = {k: row[k] for k in ("session", "archive", "incident")}
    links = support(root, root, row["support"])
    item.update(oracle=None, post=None, support=links)
    if row["archive"] is None:
        require(
            row["session"] is row["assessment"] is None and row["incident"] is not None,
            "missing archive without an incident or supplied assessment of an absent session",
        )
    else:
        folder = direct(local(root, row["session"]), True)
        same(read(folder / "config.json"), cfg, "unrelated session")
        archive = linked(root, row["archive"])
        require(
            archive["format"] == "proven.trial.archive.v1"
            and archive["candidate"]["trial"] == cfg["trial"],
            "unrelated archive",
        )
    if row["incident"] is not None:
        issue = linked(root, row["incident"])
        require(
            issue["format"] == "proven.study.incident.v1"
            and issue["cell"] == cfg["task"] + "-" + cfg["arm"]
            and issue["trial"] == cfg["trial"]
            and issue["assignmentSha256"] == identity(cfg)
            and issue["logs"],
            "unrelated incident",
        )
        support(root, root, issue["logs"])
    if row["assessment"] is not None:
        entry = fields(row["assessment"], "index relativeTo")
        base = (
            root
            if entry["relativeTo"] == "."
            else direct(local(root, entry["relativeTo"]), True)
        )
        index = path_of(root, entry["index"])
        require(index.is_relative_to(base), "assessment outside collection root")
        info = linked(root, entry["index"], True)
        collected = support(root, base, info["support"])
        require(
            "assessmentIndex" not in links.keys() | collected.keys()
            and not links.keys() & collected.keys(),
            "cannot replace or discard support links",
        )
        if cfg["task"] in WRITTEN:
            written(root, base, cfg, index, info, collected)
        else:
            item["post"] = executable(root, base, cfg, info, collected)
        links.update(collected, assessmentIndex=entry["index"])
        item["oracle"] = observation(
            root, base, cfg, driver, info["oracle"], item["post"]
        )
    require(
        item["oracle"] or item["incident"] or "testLog" in links,
        "missing evaluator, negative evidence or incident",
    )
    return item


def ledger(root, schedule, schedule_pin, refs):
    fields(refs, "format scheduleSha256 driverSha256 tickets cells")
    require(
        refs["format"] == "proven.study.references.v1"
        and refs["scheduleSha256"] == pin(schedule_pin) == identity(schedule)
        and schedule["format"] == "proven.study.schedule.v1"
        and schedule["group"] == "benchmark"
        and schedule["cells"].keys() == refs["cells"].keys() == CELLS,
        "wrong schedule, unavailable assignment omitted or unexpected cell",
    )
    driver = pin(refs["driverSha256"])
    require(type(refs["tickets"]) is list, "expected ordered ticket references")
    for ref in refs["tickets"]:
        confirm(root, ref)
    cells = {}
    seen = set()
    for name in sorted(CELLS):
        try:
            cfg = schedule["cells"][name]
            require(name == cfg["task"] + "-" + cfg["arm"], "wrong assignment")
            trial = pin(cfg["trial"], 32)
            require(trial not in seen, "reused trial")
            seen.add(trial)
            cells[name] = cell(root, cfg, driver, refs["cells"][name])
        except (ValueError, KeyError, TypeError, OSError, AttributeError) as error:
            raise ValueError(f"{name} rejected ({error})") from error
    return {
        "format": "proven.study.ledger.v1",
        "scheduleSha256": schedule_pin,
        "driverSha256": driver,
        "tickets": refs["tickets"],
        "cells": cells,
    }


def assemble(args):
    root = direct(args.relative_to or args.out.parent, True)
    require(
        root == args.out.parent and token(args.out.name),
        "output must be a new direct child of the ledger root",
    )
    schedule = read(args.schedule, args.schedule_sha256, True)
    refs = read(args.references, args.references_sha256)
    value = ledger(root, schedule, args.schedule_sha256, refs)
    return {
        "scope": "LINKS_ONLY",
        "scheduleSha256": args.schedule_sha256,
        "referencesSha256": args.references_sha256,
        "ledgerSha256": write(root, args.out.name, value),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("schedule", "references"):
        parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--relative-to", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = assemble(args)
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OSError,
        RecursionError,
    ) as error:
        print(f"Reference assembly refused ({error})", file=sys.stderr)
        return 3
    sys.stdout.buffer.write(encode(result))
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
