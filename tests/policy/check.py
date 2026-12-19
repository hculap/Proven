"""Audit captured T11 failures offline. Never launch any command in the evidence."""

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cli.transcripts import lines, objects, parse, pointer, report_views, require, token

from policy.inventory import inventory

ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(name, baseline, case):
    record = {key: case[key] for key in ("runId", "commit", "changes")}
    record.update(case=name, baseline=baseline)
    return sha(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())


def local(root, name, *, directory=False):
    """Read immutable captures. Reject links before inspecting any target."""
    require(isinstance(name, str) and name and "\\" not in name, "bad evidence name")
    path = root
    for part in name.split("/"):
        require(part not in ("", ".", ".."), "nonlocal evidence name")
        path /= part
        require(not path.is_symlink(), f"symlink in evidence path {name}")
    require(path.is_dir() if directory else path.is_file(), f"missing evidence {name}")
    return path


def snapshot(root):
    files = {}

    def visit(path):
        for item in path.iterdir():
            require(not item.is_symlink(), "unsafe snapshot link")
            if item.is_dir():
                visit(item)
            else:
                require(item.is_file(), "not a regular file")
                with item.open("rb") as stream:
                    files[item.relative_to(root).as_posix()] = hashlib.file_digest(
                        stream, "sha256"
                    ).hexdigest()

    visit(root)
    return files


def delta(folder):
    before, after = [snapshot(local(folder, side, directory=True)) for side in ("before", "after")]
    changed = {path: [before.get(path), after.get(path)] for path in before.keys() | after}
    require(changed and all(a != b for a, b in changed.values()), "missing or unchanged edit")
    return changed


def ids(command):
    argv = command["argv"]
    values = [argv[i + 1] for i, v in enumerate(argv) if v == "--run-id"]
    values.extend(v.split("=", 1)[1] for v in argv if v.startswith("--run-id="))
    env = command["envRunId"]
    require(len(values) <= 1, "duplicate --run-id")
    return values, env


def check_conflict(folder, name, command, run_id):
    verb = name.removeprefix("conflict-")
    require(verb in command["argv"], "wrong command for conflicting ID")
    values, env = ids(command)
    require(values == [run_id] and env and run_id != env, "missing conflicting IDs")
    original, edited = [
        parse(local(folder, side + "/invocation.json").read_text()) for side in ("before", "after")
    ]
    require(original == {"argv": command["argv"], "envRunId": values[0]}, "invalid conflict control")
    require(edited == {"argv": command["argv"], "envRunId": env}, "conflict fixture not exercised")


def commands(folder, name, spec, case, captured, fixture):
    flow, code = spec["flow"], spec["exit"]
    stages = {"preflight": {3} if flow == "static" else {0, 3} if flow == "evidence" else {0}}
    if flow == "trial":
        review = local(folder, "review.log").read_bytes()
        require(review.strip() and sha(review) == case["reviewSha256"], "missing trusted review")
        require(captured[0]["reviewSha256"] == case["reviewSha256"], "preflight lacks trusted review")
        stages["trial"] = {code}
    if name == "conflict-test":
        stages["test"] = {code}
    stages["report"] = {code}
    require(len(captured) == len(case["commands"]) == len(stages), "wrong command count")
    finish = 0
    for stage, planned, event in zip(stages, case["commands"], captured, strict=True):
        observed = {key: event[key] for key in ("stage", "argv", "cwd", "envRunId")}
        require(observed == planned and event["stage"] == stage, "wrong command or order")
        argv = event["argv"]
        require(isinstance(argv, list) and argv and all(isinstance(v, str) and v for v in argv), "bad argv")
        require(isinstance(event["cwd"], str) and event["cwd"], "bad cwd")
        require(event["fixtureSha256"] == fixture, "foreign fixture")
        start, end = event["startNs"], event["finishNs"]
        require(type(start) is type(end) is int and finish <= start < end, "overlapping or reversed stages")
        finish = end
        require(type(event["exit"]) is int and event["exit"] in stages[stage], f"wrong {stage} exit")
        require(all(isinstance(event[k], str) for k in ("stdout", "stderr")), "missing command streams")
        runs = event["codeRuns"]
        require(
            type(runs) is int and (runs > 0 if stage == "trial" else runs == 0), "unexpected code execution"
        )
        if name == "conflict-" + stage:
            check_conflict(folder, name, event, case["runId"])
        if stage == "report":
            require("report" in argv and "--strict" in argv, "missing strict report invocation")
            if name != "conflict-report":
                flags, env = ids(event)
                require(set(flags + ([] if env is None else [env])) == {case["runId"]}, "wrong report ID")


def report(folder, name, case, outputs):
    """Bind the final command to the on-disk refusal and its specific diagnostic."""
    run_id = case["runId"]
    require("/" not in run_id, "unsafe runId")
    bundle = local(folder, f"out/{run_id}", directory=True)

    def read(path):
        data = local(bundle, path).read_bytes()
        require(data.strip() and outputs[path] == sha(data), f"empty or altered {path}")
        return data

    raw = {
        "reportJson": read("report.json").decode(),
        "reportMd": read("report.md").decode(),
        "diagnostics": read("diagnostics.jsonl").decode(),
    }
    doc = parse(raw["reportJson"])
    run = doc["run"]
    report_views(raw, case, run["profile"], False)
    require(run["commit"] == case["commit"], "wrong report revision")
    require(run["status"] == case["status"] and run["reason"], "wrong rejection status or missing reason")
    require(run["status"].upper() not in ("FULL", "PARTIAL", "PASS", "SUCCESS"), "positive report on failure")
    require(all(token(raw["reportMd"], run[k]) for k in ("runId", "status")), "missing run in Markdown")

    expected = case["cause"]
    keys = ("phase", "code", "severity")
    require(
        all(isinstance(expected[k], str) and expected[k].strip() for k in (*keys, "token")),
        "missing expected cause",
    )
    diagnostics = lines(raw["diagnostics"])
    for item in diagnostics:
        if item["logRef"] is not None:
            read(item["logRef"])
    for item in diagnostics:
        if any(item[k] != expected[k] for k in keys):
            continue
        detail = [item[k] for k in ("message", "goal", "facts", "sourceSpan", "propertyId", "operationId")]
        if token(json.dumps(detail, ensure_ascii=False), expected["token"]):
            break
    else:
        raise ValueError("unidentified rejection cause")
    if item["logRef"] is None:
        data = local(folder, "failure.log").read_bytes()
        require(data.strip() and pointer(doc, case["inlineLog"]) == data.decode(), "missing inline log")
    if name == "open":
        require(item["goal"] and item["propertyId"], "unidentified open goal")
        require(
            any(
                p.get("propertyId") == item["propertyId"] and p.get("proofStatus") == "OPEN"
                for p in objects(doc["properties"])
            ),
            "wrong open-goal status",
        )
    if name == "survived":
        require(any("SURVIVED" in p.values() for p in objects(doc["checks"])), "missing surviving mutant")
    return {
        "phase": item["phase"],
        "code": item["code"],
        "message": item["message"],
        "logRef": item["logRef"],
    }


def verify(root, plan):
    specs, cases, base = inventory(), plan["cases"], plan["baseline"]
    require(set(specs) == cases.keys(), "trusted plan must cover the exact inventory")
    require(all(base[k] for k in ("runId", "commit", "policyCommit", "files")), "missing baseline identity")
    require(snapshot(local(root, "baseline", directory=True)) == base["files"], "altered baseline evidence")
    results = {}
    unknown = sorted(p.name for p in root.iterdir() if p.name not in specs and p.name != "baseline")
    for name, spec in specs.items():
        result = results[name] = {"expected": spec["exit"]}
        try:
            case = cases[name]
            folder = local(root, name, directory=True)
            data = local(folder, "capture.json").read_bytes()
            result["captureSha256"] = sha(data)
            capture = parse(data)
            events = capture["commands"]
            result.update(actual=events[-1]["exit"], commands=len(events), runId=case["runId"])
            result["outcomes"] = [[event["stage"], event["exit"]] for event in events]
            require(capture["case"] == name, "wrong case")
            edits = delta(folder)
            require(edits == case["changes"], "wrong edit")
            fixture = identity(name, base, case)
            result.update(fixtureSha256=fixture, edits=len(edits))
            commands(folder, name, spec, case, events, fixture)
            result["codeRuns"] = sum(event["codeRuns"] for event in events)
            result["cause"] = report(folder, name, case, events[-1]["outputs"])
        except ERRORS as exc:
            result["error"] = str(exc)
    matched = Counter(r["actual"] for r in results.values() if "error" not in r)
    return {
        "cases": results,
        "expected": len(specs),
        "captured": sum("captureSha256" in result for result in results.values()),
        "matched": matched.total(),
        "byExit": matched,
        "unexpected": unknown,
        "exit": 0 if matched.total() == len(specs) and not unknown else 5,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("paths", type=Path, nargs="*")
    args = parser.parse_args()
    if args.inventory and not args.paths:
        print(json.dumps(inventory(), indent=2))
        return 0
    if args.inventory or len(args.paths) != 2:
        parser.error("use --inventory or supply trusted.json and capture directory")
    result = {"scope": "T11 transcript verification"}
    try:
        trusted, root = args.paths
        require(root.is_dir() and not root.is_symlink(), "unsafe capture root")
        data = trusted.read_bytes()
        result["planSha256"] = sha(data)
        result.update(verify(root, parse(data)))
    except ERRORS as exc:
        result.update(exit=6, error=str(exc))
    print(json.dumps(result, sort_keys=True))
    return result["exit"]


if __name__ == "__main__":
    sys.exit(main())
