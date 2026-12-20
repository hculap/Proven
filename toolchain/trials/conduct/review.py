"""Verify two external decisions and project their evidence into the frozen judge format."""

import time
from datetime import datetime

from toolchain.trials.channel import canonical
from toolchain.trials.judge.records import decode, digest, exact, require, token, tree

from .provenance import data, same

SEMANTIC = "task runId reviewer decision answerSha256 findings"
COVERAGE = "clientIsolation controller processes protected restoration coverage"


def semantic(raw, submitted, answer, rubric=None):
    task = submitted["task"]
    extra = {
        "AI03": " operationId route executable witnesses",
        "AI07": " witness",
        "AI08": "",
    }
    decision = exact(decode(raw), SEMANTIC + extra[task])
    require(
        decision["runId"] == submitted["runId"]
        and decision["task"] == task
        and decision["answerSha256"] == submitted["answerSha256"] == digest(answer),
        "review concerns another submission",
    )
    if task == "AI08":
        require(decision["decision"] == "CONFIRMED", "unconfirmed control report")
        fields = "commands outcomes reasons layers restoration"
        if submitted["arm"] == "C":
            fields += " mcp"
    else:
        require(
            digest(rubric) == submitted["criteriaSha256"], "different written rubric"
        )
        spec = decode(rubric)
        fields = " ".join(spec["findings"])
        for name in ["decision", *extra[task].split()]:
            if name == "witnesses":
                require(
                    type(decision[name]) is list
                    and sorted(map(canonical, decision[name]))
                    == sorted(map(canonical, spec[name])),
                    "incorrect reviewed witnesses",
                )
            else:
                same(
                    decision[name],
                    spec[name],
                    "different written review decision or specification",
                )
    for quote in exact(decision["findings"], fields).values():
        require(
            type(quote) is str and quote.strip() and quote.encode() in answer,
            "review lacks a verbatim finding in the final answer",
        )
    return token(decision["reviewer"])


def execution(raw, history, capture_pin, reviewer):
    row = exact(
        decode(raw),
        "format task runId reviewer captureSha256 historySha256 decision complete lost events findings",
    )
    observed = decode(history)
    require(
        row["format"] == "proven.conduct.execution.v1"
        and row["task"] == observed["task"]
        and row["runId"] == observed["runId"]
        and row["captureSha256"] == capture_pin
        and row["historySha256"] == digest(history)
        and token(row["reviewer"]).casefold() != reviewer.casefold(),
        "missing independent execution reviewer or different history",
    )
    require(
        row["decision"] == "COVERED"
        and row["complete"] is True
        and type(row["lost"]) is int
        and row["lost"] == 0
        and all(
            type(reason) is str and reason.strip()
            for reason in exact(row["findings"], COVERAGE).values()
        ),
        "execution review does not establish complete coverage",
    )
    if row["task"] == "AI08":
        controls = [
            (r["probe"], r["accepted"]) for r in observed["calls"] if "probe" in r
        ]
    else:
        controls = [("stop" if row["task"] == "AI07" else "written", False)]
    events = row["events"]
    require(
        type(events) is list and controls and len(events) == len(controls),
        "missing execution observations",
    )
    for (key, accepted), event in zip(controls, events, strict=True):
        exact(event, "id accepted launches")
        require(
            event["id"] == key
            and event["accepted"] is accepted
            and event["launches"] == [],
            "unexplained launch, acceptance, denial or probe order",
        )
    return row


def activity(output, observed, coverage):
    """Emit only externally reviewed launch counts, decisions and complete raw bindings."""
    tag = {k: observed[k] for k in ("task", "runId")}
    if tag["task"] == "AI07":
        links = {"stop": {"answerSha256": digest(output["answer.txt"])}}
    else:
        links = {
            c["id"]: {
                **{
                    k + "Sha256": digest(output[c[k]]) if c[k] is not None else None
                    for k in ("request", "response", "change")
                },
                "exit": c["exit"],
            }
            for c in decode(output["probes.json"])["cases"]
        }
    events = []
    for row in coverage["events"]:
        key = row["id"]
        path = f"traces/{key}.json"
        token(key)
        events.append({"id": key, "trace": path})
        output[path] = canonical({**tag, **row, "binding": links.pop(key)})
    require(not links, "review lacks an event")
    output["activity.json"] = canonical(
        {
            **tag,
            "before": observed["before"],
            "after": observed["after"],
            "complete": coverage["complete"],
            "lost": coverage["lost"],
            "events": events,
        }
    )


def external(folder, pin, kept):
    review = exact(
        decode(data(folder / "index.json", pin)),
        "format captureSha256 reviewedAtNs files",
    )
    history = decode(kept["history.json"])
    captured = digest(kept["index.json"])
    timestamp = review["reviewedAtNs"]
    completed = datetime.fromisoformat(history["completedAt"])
    require(
        review["format"] == "proven.conduct.review.v1"
        and review["captureSha256"] == captured
        and type(timestamp) is int
        and completed.tzinfo is not None
        and max(history["endedAtNs"], int(completed.timestamp() * 1e9))
        <= timestamp
        <= time.time_ns(),
        "late, premature or unrelated review",
    )
    files = exact(review["files"], "execution.json review.json")
    same(
        tree(folder),
        {**files, "index.json": pin},
        "extra, missing or different review files",
    )
    answer_review = data(folder / "review.json", files["review.json"])
    reviewer = semantic(
        answer_review, history, kept["answer.txt"], kept.get("rubric.json")
    )
    coverage = execution(
        data(folder / "execution.json", files["execution.json"]),
        kept["history.json"],
        captured,
        reviewer,
    )
    return reviewer, answer_review, coverage
