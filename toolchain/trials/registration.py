"""Publish the public chart on the protected queue before issuing any cell.

A registration changes one inert data file and leaves the worker's ticket
untouched. Its single parent is the previous queue tip. This separates the
source which generated the schedule from its later, immutable commitment.
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).absolute().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests/trials")]
import protocol

from toolchain.ci.admission import git, object_id
from toolchain.ci.ticket import overlay
from toolchain.trials.channel import (
    PIN,
    canonical,
    decode,
    digest,
    identity,
    public,
    require,
)

PATHS = {
    group: "policy/trial-launch-" + group + ".json" for group in ("benchmark", "voting")
}
MARKER = "proven.study.launch.v1"
PILOTS = ("AI04", "AI05")
PINS = ("scopeSha256", "planSha256", "reviewSha256", "freezeSha256", "approvalPath")


def registered(paper, sdk, tree):
    group = paper["group"]
    require(
        set(paper)
        == {"group", "source", "chart", "cellDigests", "scheduleSha256", "protocol"}
        and group in PATHS
        and PIN.fullmatch(paper["scheduleSha256"]),
        "unrecognized public chart",
    )
    spec = paper["protocol"]
    ordered = (
        protocol.chart(spec)
        if group == "benchmark"
        else {
            "protocolSha256": identity(spec),
            "order": [{"id": "G7", "task": "G7", "arm": "G7"}],
        }
    )
    names = {row["id"] for row in ordered["order"]}
    cells = paper["cellDigests"]
    require(
        paper["chart"] == ordered
        and set(cells) == names
        and all(PIN.fullmatch(v) for v in cells.values())
        and len(set(cells.values())) == len(names)
        and set(spec["tasks"]) == {row["task"] for row in ordered["order"]}
        and spec["repetitions"] == 1
        and spec["fixed"]["sdk"] == sdk
        and spec["fixed"]["controller"]
        == identity({"source": object_id(paper["source"]), "tree": object_id(tree)}),
        "different controller, SDK, task inventory or order",
    )
    return [cell["id"] for cell in ordered["order"]]


def load_marker(commit, parent):
    change = git("diff", "--name-status", "--no-renames", parent, commit)
    for group, path in PATHS.items():
        if change != ("A\t" + path + "\n").encode():
            continue
        raw = git("show", commit + ":" + path)
        entry = decode(raw)
        require(
            public(entry) == raw
            and set(entry) == {"format", "chart", "previous", "projectionSha256"}
            and entry["previous"] == parent
            and entry["format"] == MARKER
            and entry["chart"]["group"] == group
            and digest(projection(entry["chart"])) == entry["projectionSha256"]
            and git("ls-tree", commit, "--", path).startswith(b"100644 blob "),
            "unrecognized registration",
        )
        return entry
    require(False, "queue step is neither a trial nor a chart")


def projected(doc):
    return {
        **{k: doc[k] for k in ("group", "source", "chart", "protocol")},
        "cellDigests": {k: identity(cfg) for k, cfg in doc["cells"].items()},
        "scheduleSha256": identity(doc),
    }


def projection(doc):
    return (
        json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
        + "\n"
    ).encode()


def reviewed_pilots(record, observed, sdk, proof):
    require(
        set(record)
        == {
            "format",
            "decision",
            "sdkSha256",
            "observations",
            "reviewer",
            "reviewSha256",
        }
        and record["format"] == "proven.study.pilots.v1"
        and record["decision"] == "VERIFIED"
        and record["sdkSha256"] == sdk
        and record["reviewer"] == "codex-oas_tests"
        and record["reviewSha256"] == digest(proof)
        and [
            line
            for line in proof.splitlines()
            if line.strip().startswith(b"observationsSha256=")
        ]
        == [b"observationsSha256=" + identity(record["observations"]).encode()]
        and set(record["observations"]) == set(observed) == set(PILOTS),
        "missing independent review of the two starter observations",
    )
    for task, details in record["observations"].items():
        control, cfg = observed[task]
        require(
            set(details)
            == {
                "control",
                "trial",
                "cellSha256",
                "run",
                "job",
                "authenticatedSha256",
                "outcome",
            }
            and details["control"] == control
            and details["trial"] == cfg["trial"]
            and details["cellSha256"] == identity(cfg)
            and details["outcome"] == "OPEN_GOAL"
            and all(type(details[k]) is int and details[k] > 0 for k in ("run", "job"))
            and PIN.fullmatch(details["authenticatedSha256"]),
            "unrelated or failed starter observation",
        )
    require(
        all(
            len({r[k] for r in record["observations"].values()}) == 2
            for k in ("job", "authenticatedSha256")
        ),
        "duplicate pilot observation",
    )


def confirm(paper, pilots, candidate):
    source = object_id(paper["source"])
    tree = git("rev-parse", source + "^{tree}").decode().strip()
    order = registered(paper, candidate["sdkSha256"], tree)
    prefix = "docs/trials/" + candidate["release"]
    path = prefix + "-" + paper["group"] + "/reviews.json"
    reviews = git("show", source + ":" + path)
    require(
        all(
            r["review"] == digest(reviews) for r in paper["protocol"]["tasks"].values()
        ),
        "different experiment reviews",
    )
    if paper["group"] == "benchmark":
        root = source + ":docs/reviews/" + candidate["release"] + "-pilots"
        reviewed_pilots(
            decode(git("show", root + ".json")),
            pilots,
            candidate["sdkSha256"],
            git("show", root + ".md"),
        )
    return order


def consume(paper, order, offset, trials, pilots):
    size = len(trials)
    group = paper["group"]
    batch = order[offset : offset + size]
    require(
        1 <= size <= 8
        and len(batch) == size
        and {identity(cfg) for cfg in trials.values()}
        == {paper["cellDigests"][k] for k in batch},
        "different cells or nonconsecutive trial batch",
    )
    for cfg in trials.values():
        task = cfg["task"]
        name = "G7" if task == "G7" else task + "-" + cfg["arm"]
        require(
            cfg["source"] == paper["source"]
            and cfg["protocolSha256"] == paper["chart"]["protocolSha256"]
            and name in batch
            and identity(cfg) == paper["cellDigests"][name]
            and ("voting" if name == "G7" else "benchmark") == group,
            "assignment disagrees with public chart",
        )
        if task in PILOTS:
            pilot = pilots[task][1]
            require(
                all(cfg[k] == pilot[k] for k in PINS),
                "observed a different supplied project",
            )
    return offset + size


def ordered(sequence, candidate):
    pilots, charts, positions = {}, {}, {}
    active = None
    for control, ticket in sequence:
        if ticket["format"] == MARKER:
            require(active is None, "unfinished campaign before another launch")
            paper = ticket["chart"]
            key = paper["group"]
            require(key not in charts, "another launch of the same campaign")
            charts[key] = (paper, confirm(paper, pilots, candidate))
            positions[key] = 0
            active = key
            continue
        trials = ticket["trials"]
        first = next(iter(trials.values()))
        if first["task"] in ("calibration", "T13"):
            require(active is None, "worker interleaved with a registered campaign")
            continue
        if first.get("exercise") == "starter":
            require(active is None, "starter run interleaved with a campaign")
            for cfg in trials.values():
                require(cfg["task"] not in pilots, "repeated starter measurement")
                pilots[cfg["task"]] = (control, cfg)
            continue
        key = "voting" if first["task"] == "G7" else "benchmark"
        require(key in charts and key == active, "missing or completed schedule")
        paper, order = charts[key]
        positions[key] = consume(paper, order, positions[key], trials, pilots)
        if positions[key] == len(order):
            active = None


def announce(args):
    from toolchain.trials import campaign, enrollment

    doc = decode(campaign.file(campaign.safe(args.schedule)))
    source = git("rev-parse", "HEAD").decode().strip()
    require(
        source == doc["source"]
        and identity(doc) == args.schedule_sha256
        and not git("status", "--porcelain", "--untracked-files=all"),
        "unexpected schedule or operator checkout",
    )
    campaign.verify_preparation(doc)
    paper = projected(doc)
    body = projection(paper)
    require(
        digest(body) == args.projection_sha256
        and body == campaign.file(campaign.safe(args.projection)),
        "schedule differs from inspected public projection",
    )
    previous = object_id(args.previous)
    entry = {
        "format": MARKER,
        "chart": paper,
        "previous": previous,
        "projectionSha256": digest(body),
    }
    first = next(iter(doc["cells"].values()))
    decision = enrollment.permit(first["sdk"])
    enrollment.current(previous)
    history = enrollment.sequence(previous)
    enrollment.audit(enrollment.assignments(history), enrollment.retained(), decision)
    tentative = []
    for row in doc["chart"]["order"]:
        cfg = doc["cells"][row["id"]]
        tentative.append(
            {
                "format": "proven.trials.v1",
                "source": source,
                "trials": {cfg["trial"]: cfg},
            }
        )
    enrollment.audit(
        [*enrollment.assignments(history), *tentative], enrollment.retained(), decision
    )
    ordered(
        [*history, (None, entry), *((None, t) for t in tentative)],
        decision["candidate"],
    )
    control = overlay(
        previous,
        PATHS[doc["group"]],
        public(entry),
        "ci: freeze the " + doc["group"] + " schedule before enrollment",
        previous,
    )
    require(load_marker(control, previous) == entry, "unrelated registration overlay")
    print(
        canonical(
            {"control": control, "previous": previous, "markerSha256": identity(entry)}
        ).decode(),
        end="",
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(
        description="Generate an inert queue commitment after external review. No push."
    )
    for name in (
        "schedule",
        "schedule-sha256",
        "projection",
        "projection-sha256",
        "previous",
    ):
        p.add_argument("--" + name, required=True)
    announce(p.parse_args())
