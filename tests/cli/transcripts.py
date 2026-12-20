"""Verify T12 transcripts offline. This program never executes a captured argv."""

import argparse
import hashlib
import json
import re
import signal
import sys
from collections import Counter
from itertools import pairwise
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from inventory import inventory, priority
else:
    from .inventory import inventory, priority

PROOFS = {"PROVED", "ASSUMED", "UNVERIFIED", "OPEN", "ERROR"}
TESTS = {"PASS", "FAIL", "NOT_RUN", "ERROR"}
DIAGNOSTIC = (
    "phase",
    "code",
    "severity",
    "operationId",
    "propertyId",
    "goal",
    "sourceSpan",
    "generatedSpan",
    "facts",
    "message",
    "logRef",
    "suggestedAction",
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def reject_constant(token):
    raise ValueError(f"non-JSON constant {token}")


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), "duplicate JSON key")
    return dict(pairs)


def parse(text):
    item = json.loads(text, object_pairs_hook=unique, parse_constant=reject_constant)
    require(isinstance(item, dict) and item, "expected a nonempty JSON object")
    return item


def lines(raw):
    entries = raw.removesuffix("\n").split("\n")
    return [parse(line) for line in entries]


def objects(value):
    if isinstance(value, dict):
        yield value
        for nested in value.values():
            yield from objects(nested)
    elif isinstance(value, list):
        for nested in value:
            yield from objects(nested)


def pointer(value, path):
    """RFC 6901 path selected in the independent controller, before capture."""
    require(path.startswith("/"), "missing field pointer")
    for segment in path[1:].split("/"):
        key = segment.replace("~1", "/").replace("~0", "~")
        if isinstance(value, list):
            require(re.fullmatch(r"0|[1-9][0-9]*", key), "invalid index")
            value = value[int(key)]
        else:
            value = value[key]
    return value


def token(text, value):
    word = str(value).lower() if isinstance(value, bool) else str(value)
    return bool(word) and re.search(r"(?<![\w-])" + re.escape(word) + r"(?![\w-])", text) is not None


def statuses(value, *, draft=False):
    for obj in objects(value):
        if "proofStatus" in obj:
            require(obj["proofStatus"] in PROOFS, "invalid proofStatus")
            require(not draft or obj["proofStatus"] != "PROVED", "draft supplied a proof verdict")
        if "testStatus" in obj:
            require(obj["testStatus"] in TESTS, "invalid testStatus")


def report_views(row, run, profile, strict_pass):
    report = parse(row["reportJson"])
    md = row["reportMd"]
    require(isinstance(md, str) and md.strip(), "empty Markdown report")
    require(
        {"run", "inputs", "build", "operations", "properties", "checks", "diagnostics"} <= report.keys(),
        "incomplete Appendix C report",
    )
    require(report["run"]["runId"] == run["runId"], "foreign report run")
    require(report["run"]["status"] != "FULL", "PR-stage report awarded release")
    statuses(report)
    if "diagnostics" in row:
        stream = row["diagnostics"]
        require(isinstance(stream, str), "expected captured diagnostics text")
        # Appendix C encodes one line per entry. Only the empty array
        # corresponds to a zero-byte stream. A blank line is malformed.
        if stream == "":
            require(report["diagnostics"] == [], "empty stream with reported diagnostics")
        captured = Counter(detail_key(item) for item in (lines(stream) if stream != "" else []))
        reported = Counter(
            detail_key(item) for item in objects(report["diagnostics"]) if set(DIAGNOSTIC) <= item.keys()
        )
        require(not (captured - reported), "report lost diagnostic details from diagnostics.jsonl")
    for op in objects(report["operations"]):
        if "operationId" in op:
            require(token(md, op["operationId"]), "missing operation in Markdown")
    expected = {f"V{i:02}" for i in range(1, 12 if profile == "extension" else 11)}
    present = set()
    props = [
        p for p in objects(report["properties"]) if {"propertyId", "proofStatus", "testStatus"} <= p.keys()
    ]
    ids = {p["propertyId"] for p in props}
    md_lines = md.splitlines()
    starts = [i for i, line in enumerate(md_lines) if any(token(line, name) for name in ids)]
    passages = ["\n".join(md_lines[i:j]) for i, j in pairwise([*starts, len(md_lines)])]
    for prop in props:
        name, proof, test = prop["propertyId"], prop["proofStatus"], prop["testStatus"]
        if name in expected:
            present.add(name)
            if strict_pass:
                require(prop["required"] is True and proof == "PROVED", f"unproved required {name}")
        # A table row or a heading and its body may express the same fields.
        require(
            any(all(token(s, v) for v in (name, proof, test)) for s in passages),
            f"{name} status mismatch in Markdown",
        )
    if strict_pass:
        require(present == expected, f"missing required properties {sorted(expected - present)}")


def detail_key(record):
    require(all(key in record for key in DIAGNOSTIC), "diagnostic missing Appendix C fields")
    require(record["code"] and record["phase"] and record["message"], "empty diagnostic identity")
    return json.dumps([record[key] for key in DIAGNOSTIC], sort_keys=True, allow_nan=False)


def diagnostic_union(spec, row, controls):
    """Use a multiset so identical failure codes cannot hide dropped details."""
    scenario = spec["scenario"]
    fixture = controls["unions"][scenario]
    failures = fixture["failures"]
    classes = [item["exit"] for item in failures]
    expected = [detail_key(item["detail"]) for item in failures]
    actual = Counter(detail_key(item) for item in lines(row["diagnostics"]))
    if scenario == "truncation":
        emitted = fixture["firstEmitted"]
        require(set(classes) == {4} and 0 < emitted < len(expected), "invalid truncation fixture")
        require(not (Counter(expected[:emitted]) - actual), "lost an initially emitted error")
        unresolved = detail_key(fixture["unresolved"])
        require(unresolved not in expected, "unresolved attribution must have its own identity")
        if Counter(expected) - actual:
            require(actual[unresolved] and row["status"] == 6, "unattributed errors need tool failure")
            return
        require(not actual[unresolved], "unresolved attribution after complete recovery")
    else:
        require(set(classes) == set(spec["errors"]), "wrong injected error classes")
    require(not (Counter(expected) - actual), "lost or altered simultaneous failures")
    require(row["status"] == priority(classes), "wrong error precedence")


def project(spec, row, payload, controls, run):
    name = spec["scenario"]
    if not spec["fields"]:
        return
    selected = controls["fields"][name]
    require(set(spec["fields"]) <= selected.keys(), "missing comparison field")
    for label, selection in selected.items():
        path, expected, *human = selection
        if label in {"runId", "elf", "port", "sha256"}:
            require(expected == "$" + label and not human, f"unbound {label}")
            expected = run[label]
        require(type(expected) in (str, bool, int) and expected != "", "invalid expectation")
        if spec["view"] == "json":
            got = pointer(payload, path)
            if label in {"port", "sha256"} and isinstance(got, str):
                require(token(got, expected), f"{label} differs at {path}")
            else:
                require(type(got) is type(expected) and got == expected, f"{label} differs at {path}")
        else:
            text = row["stdout"] + ("\n" + row["stderr"] if spec["errors"] else "")
            require(token(text, human[0] if human else expected), f"missing {label} in text")


def verify_one(spec, row, controls):
    view, scenario = spec["view"], spec["scenario"]
    run = controls[view]
    substitutions = {
        "$launcher": controls["launcher"],
        "$repo": controls["repo"],
        "$app": controls["app"],
        "$runId": run["runId"],
        "$other": controls["other"],
    }
    require(all(isinstance(v, str) and v for v in substitutions.values()), "invalid control identifiers")
    require(run["runId"] != controls["other"], "invalid conflict fixture")
    require(row["argv"] == [substitutions.get(a, a) for a in spec["argv"]], "wrong argv")
    require(row["cwd"] == substitutions[spec["cwd"]], "wrong working directory")
    require(row["envRunId"] == substitutions.get(spec["envRunId"]), "wrong PROVEN_RUN_ID")
    require(type(row["status"]) is int, "expected integer exit code")
    stopped = (
        scenario == "dev.ok"
        and row.get("controllerStopped") is True
        and row["status"] in (-signal.SIGTERM, -signal.SIGINT)
    )
    require(stopped or row["status"] in spec["exits"], f"unexpected exit {row['status']}")
    require(isinstance(row["stdout"], str) and isinstance(row["stderr"], str), "expected captured streams")
    if scenario == "dev.ok":
        require(type(run["port"]) is int and 0 < run["port"] < 65536, "bad listener observation")
        require(re.fullmatch("[0-9a-fA-F]{64}", run["sha256"]), "bad observed digest")
    payload = None
    if view == "json":
        payload = lines(row["stdout"]) if scenario == "dev.ok" else parse(row["stdout"])
        statuses(payload, draft=spec["argv"][1] == "check")
        if scenario in {"test.ok", "test.subset", "mutate.ok", "report.ok", "report.working"}:
            require(payload.get("runId", run["runId"]) == run["runId"], "foreign run in JSON")
    if scenario.endswith(".help"):
        require(token(row["stdout"], spec["argv"][1]), "help omits command")
    if scenario == "check.unknown":
        marker = controls["stderrMarker"]
        require(marker and marker in row["stderr"] and marker not in row["stdout"], "tool log routing")
    project(spec, row, payload, controls, run)
    if scenario.startswith("priority.") or scenario == "truncation":
        diagnostic_union(spec, row, controls)
    if spec["argv"][1] == "report" and ("--strict" in spec["argv"] or scenario == "report.working"):
        report_views(row, run, controls["profile"], scenario == "report.ok")


def verify(controls, rows):
    require(controls["profile"] in ("base", "extension"), "unknown profile")
    required = inventory()
    seen, failures = set(), {}
    for row in rows:
        key = row["case"]
        require(key in required and key not in seen, f"unexpected or duplicate case {key}")
        seen.add(key)
        try:
            verify_one(required[key], row, controls)
        except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
            failures[key] = str(exc)
    return {"cases": len(seen), "missing": sorted(required.keys() - seen), "failures": failures}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("files", nargs="*", type=Path, metavar="PATH")
    args = parser.parse_args()
    if args.inventory and not args.files:
        print(json.dumps(inventory(), indent=2))
        return 0
    if args.inventory or len(args.files) != 2:
        parser.error("use --inventory or supply controller.json and captures.jsonl")
    result = {"scope": "T12 transcript verification"}
    try:
        controls, capture = [path.read_bytes() for path in args.files]
        result["controllerSha256"] = hashlib.sha256(controls).hexdigest()
        result["captureSha256"] = hashlib.sha256(capture).hexdigest()
        result.update(verify(parse(controls.decode()), lines(capture.decode())))
        code = 5 if result["failures"] or result["missing"] else 0
    except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError) as exc:
        result["reason"] = str(exc)
        code = 6
    result["exit"] = code
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
