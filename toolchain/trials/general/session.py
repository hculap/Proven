"""Bind a frozen review to actual trial records without considering a successful trial proven."""

import re
import sys
import time
from pathlib import Path

from expectations import TASKS, oracle
from sealed import (
    digest,
    directory,
    encode,
    fields,
    file,
    local,
    need,
    parse,
    pin,
    pins,
    sub,
    text,
    token,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from toolchain.trials import predecessor

RECEIPTS = ("config.json", "start.json", "end.json", "submission.json", "receipt.json")


def collect(folder):
    """Project the supervisor's receipts without copying its private working directory."""
    root = directory(folder)
    receipts = {name: file(root / name) for name in RECEIPTS}
    config, start, end, submission, receipt = (parse(receipts[k]) for k in RECEIPTS)
    need(all(encode(parse(raw)) == raw for raw in receipts.values()), "noncanonical session input")
    logs = {}

    def retain(name):
        source = root / local(name)
        directory(source.parent)
        content = file(source)
        logs[name] = digest(content)
        return content

    ready = parse(retain("ready.json"))
    controller = parse(retain("controller.json"))
    process = parse(retain("process.json"))
    initial = parse(retain("initial.json"))
    need(
        ready["ready"] == digest(receipts["config.json"])
        and ready["time"] <= start["start"]
        and controller["operatorOpenedNs"] <= start["start"]
        and controller["trial"] == config["trial"] == end["trial"]
        and controller["controller"] == config["source"]
        and controller["harness"] == config["client"]
        and controller["humanInterventions"] == 0
        and controller["queueAndInstallNs"] >= 0
        and controller["permissionProbe"] == parse(retain("probe.json"))
        and controller["sdk"] == digest(encode(config["sdk"]))
        and controller["workspace"] == {k: digest(v.encode()) for k, v in initial.items()}
        and process["state"] == end["state"] == submission["finish"] == "submitted"
        and process["returncode"] == 0
        and process["turnFailed"] is False
        and digest(receipts["end.json"]) == submission["record"]
        and digest(receipts["submission.json"]) == receipt["recorded"]
        and receipt["attempted"] == len(end["observations"])
        and end["source"] == digest(encode(submission["files"])),
        "unsubmitted, unrelated or inconsistent supervisor records",
    )
    need(retain("prompt.txt").strip(), "empty public prompt")
    retain("changes.patch")
    for index, row in enumerate(end["observations"], 1):
        location = f"observation-{index:04d}/"
        clock = parse(retain(location + "clock.json"))
        need(
            clock == {k: v for k, v in row.items() if k not in ("layer", "response", "exit")}
            and clock["ordinal"] == index,
            "unrelated tool receipt",
        )
        denied = row["layer"] == "model-boundary"
        if denied:
            need(
                parse(retain(location + "denied.json"))
                == {"refusal": "model-boundary", "meter": clock},
                "different tool refusal",
            )
        else:
            request = parse(retain(location + "request.json"))
            need(
                request["meter"] == clock and digest(encode(request["call"])) == clock["request"],
                "unrelated command",
            )
        response = retain(location + ("local-refusal.json" if denied else "response.json"))
        result = parse(response)
        need(
            digest(response) == row["response"]
            and result["answer"]["code"] == row["exit"]
            and result["layer"] == row["layer"],
            "response does not match the recorded observation",
        )
    return receipts, {
        "measurementSha256": digest(encode(pins(receipts))),
        "sourceSha256": end["source"],
        "controllerLogs": logs,
        "job": ready["job"],
        "trial": config["trial"],
        "grant": None,
    }


def snapshot(files):
    return digest(encode({name: text(raw) for name, raw in files.items()}))


def freeze(raw, when):
    spec, sdk, _, _ = oracle(raw)
    need(type(when) is int and 0 < when <= time.time_ns(), "invalid freeze time")
    base = sub(raw, "base/")
    public = base or sub(raw, "training/")
    need(
        public.get("AGENTS.md")
        and public.get("CLAUDE.md")
        and any(k.startswith("skills/") for k in public),
        "missing approved instructions or skills",
    )
    if base:
        training = sub(raw, "training/")
        need(
            all(base.get(name) == data for name, data in training.items()),
            "training differs from supplied application",
        )
    return {
        "format": "proven.judging.freeze.v1",
        "task": spec["task"],
        "mode": TASKS[spec["task"]],
        "frozenAtNs": when,
        "sdkSha256": digest(encode(sdk)),
        "intentSha256": digest(raw["intent.md"]),
        "criteriaSha256": digest(raw["criteria.json"]),
        "checksSha256": digest(raw["checks.json"]),
        "inputs": pins(raw),
        "authorization": None,
    }


def frozen(data, pin_value):
    root = data["freeze.json"]
    need(digest(root) == pin(pin_value), "unrecognized freeze")
    material = sub(data, "inputs/")
    obj = parse(root)
    need(
        len(data) == len(material) + 1 and encode(freeze(material, obj["frozenAtNs"])) == root,
        "changed freeze",
    )
    return material, obj


def application(name):
    need(
        type(name) is str
        and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name)
        and name not in ("home", "cache", "tmp"),
        "unknown or reserved application directory",
    )
    return name


def extension_submission(config, baseline, visible):
    """Reconstruct the initial projection from the frozen predecessor.

    The participant can submit after editing without a final SDK command.
    Apply the same gate to that exact visible snapshot, independently of
    the checks of submitted formulas, tests and U04 in later stages.
    """
    projection = predecessor.project({key: text(data) for key, data in baseline.items()})
    need(
        encode(config.get("predecessor")) == encode(projection),
        "unrelated extension baseline projection",
    )
    predecessor.admit(config, visible)


def submit(package, assignment, raw, source_pin, measurement_pin):
    files = pins(package)
    need(digest(encode(files)) == pin(measurement_pin), "measurement files changed")
    fields(package, "config.json start.json end.json submission.json receipt.json", "measurement")
    config, start, end, submission, receipt = [
        parse(package[n + ".json"]) for n in ("config", "start", "end", "submission", "receipt")
    ]
    for item, name in [
        (config, "config"),
        (start, "start"),
        (end, "end"),
        (submission, "submission"),
        (receipt, "receipt"),
    ]:
        need(encode(item) == package[name + ".json"], "noncanonical supervisor record")
    fields(start, "start deadline", "clock")
    fields(end, "trial observations state end elapsedNs source", "end")
    fields(submission, "finish files record", "submission")
    fields(receipt, "recorded attempted iterations", "receipt")
    budget = config["budget"]
    fields(budget, "activeSeconds iterations toolCalls", "measurement budget")
    need(all(type(v) is int and v > 0 for v in budget.values()), "invalid budget")
    seconds = budget["activeSeconds"]
    task = assignment["task"]
    need(
        config["task"] == task
        and config["arm"] in (("G7",) if task == "G7" else ("A", "B", "C"))
        and config["trial"] == end["trial"]
        and re.fullmatch("[0-9a-f]{32}", config["trial"])
        and config["freezeSha256"] == digest(encode(assignment))
        and digest(encode(config["sdk"])) == assignment["sdkSha256"]
        and re.fullmatch("[0-9a-f]{40}", config["source"]),
        "wrong trial, SDK, task or frozen policy",
    )
    application(config["project"])
    need(
        type(seconds) is int
        and seconds > 0
        and all(
            type(k) is int
            for k in (
                start["start"],
                start["deadline"],
                end["end"],
                end["elapsedNs"],
                receipt["attempted"],
                receipt["iterations"],
            )
        )
        and assignment["frozenAtNs"] < start["start"] <= end["end"] <= start["deadline"]
        and end["end"] <= time.time_ns()
        and 0 <= end["elapsedNs"] <= seconds * 10**9
        and start["deadline"] - start["start"] == seconds * 10**9,
        "measurement outside budget",
    )
    logs = end["observations"]
    need(
        type(logs) is list
        and len(logs) == receipt["attempted"] <= budget["toolCalls"]
        and 0 <= receipt["iterations"] <= budget["iterations"]
        and [r["ordinal"] for r in logs] == list(range(1, len(logs) + 1))
        and receipt["iterations"] == (logs[-1]["iterations"] if logs else 0),
        "inconsistent or excessive attempt counts",
    )
    iterations = elapsed = 0
    for row in logs:
        fields(
            row, "ordinal operation iterations elapsedNs request layer response exit", "observation"
        )
        iterations += int(row["operation"] in ("check", "prove", "dev", "build"))
        need(
            all(type(row[k]) is int for k in ("elapsedNs", "iterations", "ordinal", "exit"))
            and elapsed <= row["elapsedNs"] <= end["elapsedNs"]
            and row["iterations"] == iterations
            and row["exit"] in (0, 2, 3, 4, 5, 6)
            and row["layer"] in ("model-boundary", "sdk", "operator", "static-review")
            and token(row["operation"])
            and pin(row["request"])
            and pin(row["response"]),
            "unaccounted tool request or attempt",
        )
        elapsed = row["elapsedNs"]
    need(
        end["state"] == submission["finish"] == "submitted"
        and submission["record"] == digest(encode(end))
        and receipt["recorded"] == digest(encode(submission)),
        "unsubmitted trial or unrelated observation",
    )
    visible = submission["files"]
    need(
        type(visible) is dict
        and visible
        and len(visible) <= 400
        and all(
            type(s) is str and "\0" not in s and len(s.encode()) <= 512 * 1024
            for s in visible.values()
        )
        and len(encode(visible)) <= 3 * 1024 * 1024,
        "unsafe source view",
    )
    need(digest(encode(visible)) == end["source"] == pin(source_pin), "different submitted project")
    actual = {local(k): v.encode() for k, v in visible.items()}
    need(all(not name.startswith("out/") for name in actual), "submitted generated state")
    protected = sub(raw, "base/") or sub(raw, "training/")
    if task in ("AI02", "AI06"):
        extension_submission(config, sub(raw, "base/"), visible)
    need(
        all(actual.get(k) == protected[k] for k in ("AGENTS.md", "CLAUDE.md")),
        "changed public instructions",
    )
    training = {
        k: v
        for k, v in protected.items()
        if k.startswith(("skills/", ".agents/skills/", ".claude/skills/"))
    }
    skills = {
        k: v
        for k, v in actual.items()
        if k.startswith(("skills/", ".agents/skills/", ".claude/skills/"))
    }
    if config["arm"] == "A":
        need(not skills, "skills leaked into CLI-only submission")
        actual.update(training)
    else:
        need(skills == training, "changed or unexpected instruction files")
    anchors = {
        "trial": token(config["trial"]),
        "arm": config["arm"],
        "project": config["project"],
        "task": task,
        "sdkSha256": assignment["sdkSha256"],
        "freezeSha256": config["freezeSha256"],
        "source": source_pin,
        "fullSource": snapshot(actual),
        "restored": pins(training) if config["arm"] == "A" else {},
        "reviewedInputs": files,
        "measurementSha256": measurement_pin,
        "start": start["start"],
        "end": end["end"],
        "revision": config["source"],
        "attempted": receipt["attempted"],
        "iterations": receipt["iterations"],
        "elapsedNs": end["elapsedNs"],
    }
    return actual, anchors
