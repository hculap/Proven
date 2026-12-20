"""Independent Appendix C v1 structural and evidence cross-checks, without running any submitted files."""

import argparse
import copy
import hashlib
import html
import json
import re
import stat
from pathlib import Path
from urllib.parse import unquote

from jsonschema import Draft202012Validator

SCHEMA = Path(__file__).absolute().parents[2] / "schemas/report-v1.json"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def parse(data):
    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), "duplicate JSON key")
        return result

    def invalid(value):
        raise ValueError(f"non-finite JSON value {value}")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=invalid)


def compact(item, *, sorted_keys=False):
    return json.dumps(
        item, ensure_ascii=False, sort_keys=sorted_keys, separators=(",", ":"), allow_nan=False
    ).encode()


def direct(root, name):
    parts = name.split("/")
    require(not any(c in name for c in "\\:?#%") and name.isprintable(), f"bad path {name!r}")
    require(all(s not in ("", ".", "..") for s in parts), f"nonlocal path {name!r}")
    for part in parts[:-1]:
        root /= part
        require(stat.S_ISDIR(root.lstat().st_mode), f"indirect directory {name!r}")
    path = root / parts[-1]
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"invalid evidence link {name!r}")
    return path


def evidence(doc):
    run, build, c = doc["run"], doc["build"], doc["checks"]
    result = set(build["evidence"])
    result.update(action["logRef"] for action in build["actions"])
    result.update({issue["logRef"] for issue in doc["diagnostics"]} - {None})
    result.update(link["evidence"] for link in run["linkedRuns"])
    result.update({m["diff"] for m in c["mutations"]} - {None})
    for group in [
        doc["properties"],
        c["mutations"],
        c["tests"],
        c["gates"].values(),
        c["additions"].values(),
        c["reviews"],
    ]:
        for row in group:
            result.update(row["evidence"])
    if c["checkerReceipt"]:
        result.add(c["checkerReceipt"])
    if c["bridge"]:
        result.update(c["bridge"][k] for k in ("nativeFailure", "cleanRepeatFailure"))
    return result


def same_row(markdown, *fields):
    expected = [str(x) for x in fields]
    require(any(line[: len(expected)] == expected for line in markdown), f"missing Markdown row {expected}")


def views(root, doc):
    raw = direct(root, "report.md").read_text()
    rows = [
        [html.unescape(s.strip()) for s in row[1:-1].split("|")]
        for row in raw.splitlines()
        if row.startswith("|") and row.endswith("|")
    ]
    run = doc["run"]
    checks = doc["checks"]
    same_row(rows, "Run ID", run["runId"])
    same_row(rows, "Revision", run["commit"])
    require("**" + run["status"] + "**" in raw, "missing Markdown decision")
    for item in doc["operations"]:
        same_row(rows, item["operationId"], item["method"], item["template"], item["symbol"])
    for item in doc["properties"]:
        same_row(rows, item["propertyId"], item["proofStatus"], item["testStatus"], item["operationId"])
    for item in checks["tests"]:
        same_row(rows, item["id"], item["status"])
    for item in checks["mutations"]:
        same_row(rows, item["id"], item["kind"], item["status"])
    for id_, gate in (checks["gates"] | checks["additions"]).items():
        same_row(rows, id_, gate["status"])
    links = set()
    for url in re.findall(r"\]\(([^)]*)\)", raw):
        require(url.startswith("./"), "external Markdown link")
        links.add(unquote(url[2:], errors="strict"))
    require(
        links == evidence(doc) | {"inputs.json", "report.json", "diagnostics.jsonl"},
        "Markdown evidence links diverge",
    )
    for path in sorted(links):
        direct(root, path)


def confirm_claims(doc):
    c, b = doc["checks"], doc["build"]
    required = set(c["required"])
    present = {row["propertyId"] for row in doc["properties"] if row["required"]}
    for key, observed in (
        ("present", present),
        ("missing", required - present),
        ("unexpected", present - required),
    ):
        require(c[key] == sorted(observed), f"incorrect {key} claims")
    granted = doc["run"]["status"] in {"PASS", "FULL", "PARTIAL"} or c["original"] == "FULL"
    proved = [p for p in doc["properties"] if p["proofStatus"] == "PROVED"]
    if proved or granted:
        require(doc["inputs"]["files"] and doc["inputs"]["files"] == doc["inputs"]["after"], "stale proof")
        require(
            b["publishedSha256"]
            and b["publishedSha256"] == b["verdictSha256"]
            and b["exit"] == 0
            and not b["axioms"],
            "invalid publication",
        )

        def matching(mnemonic):
            return [
                a
                for a in b["actions"]
                if a["mnemonic"] == mnemonic and a["target"] == doc["run"]["target"] and a["exit"] == 0
            ]

        for m in ("RattleVerdict", "RattlePublish"):
            rows = matching(m)
            require(
                len(rows) == 1 and b["publishedSha256"] in rows[0]["outputs"].values(),
                f"no matching {m} execution",
            )
        theorem = matching("RattleTheorem")
        require(
            len(theorem) == 1 and all(p["actionId"] == theorem[0]["id"] for p in proved),
            "unbound claim action",
        )
        for p in proved:
            require(p["automatic"] != bool(p["proofFile"]), "ambiguous proof source")
            require(
                all(doc["inputs"]["files"].get(name) == digest for name, digest in p["dependencies"].items()),
                "unbound protected dependency",
            )
    if not granted:
        return
    require(
        present == required and all(not d["exit"] for d in doc["diagnostics"]),
        "passing with missing claims or errors",
    )
    for key, expected in (("tests", "requiredTests"), ("mutations", "requiredMutations")):
        require(sorted(c[expected]) == sorted(x["id"] for x in c[key]), f"incorrect {key} roster")
    require(b["executedSha256"] == b["publishedSha256"], "different tested program")
    require(
        {t["executedSha256"] for t in c["tests"] if t["executedSha256"]} == {b["publishedSha256"]},
        "no consistent execution evidence",
    )
    require(
        all(t["probeSha256"] != b["publishedSha256"] for t in c["tests"]),
        "instrumentation cannot replace application",
    )
    if doc["run"]["scope"] != "STANDALONE":
        require(
            any(t["id"] == "T08" and t["probeSha256"] for t in c["tests"]),
            "T08 instrumented application absent",
        )


def validate(root, validator, refusal_fixture=False):
    root = root.absolute()
    require(
        root.resolve(strict=True) == root and stat.S_ISDIR(root.lstat().st_mode), "indirect run directory"
    )
    raw = direct(root, "report.json").read_bytes()
    doc = parse(raw)
    validator.validate(doc)
    require(refusal_fixture or doc["run"]["runId"] == root.name, "foreign run")
    require(compact(doc) + b"\n" == raw, "noncanonical report encoding")
    require(
        compact(doc["inputs"]) + b"\n" == direct(root, "inputs.json").read_bytes(),
        "inputs.json differs from report",
    )
    diagnostics = b"".join(compact(d) + b"\n" for d in doc["diagnostics"])
    require(
        diagnostics == direct(root, "diagnostics.jsonl").read_bytes(), "diagnostics.jsonl differs from report"
    )
    for key, field in (("files", "sha256"), ("after", "afterSha256")):
        value = hashlib.sha256(compact(doc["inputs"][key], sorted_keys=True)).hexdigest()
        require(doc["inputs"][field] == value, f"wrong {field}")
    views(root, doc)
    confirm_claims(doc)
    return doc


def negative_schema_controls(doc, validator):
    require(
        doc["run"]["status"] == "REJECTED" and doc["diagnostics"][0]["exit"] == 4,
        "expected artificial open-goal refusal",
    )
    locations = [
        (),
        ("run",),
        ("run", "toolchain"),
        ("run", "timings"),
        ("inputs",),
        ("build",),
        ("checks",),
        ("checks", "tests", 0),
        ("checks", "mutations", 0),
        ("checks", "reviews", 0),
        ("checks", "gates", "G1"),
        ("operations", 0),
        ("properties", 0),
        ("diagnostics", 0),
    ]

    def at(value, path):
        for part in path:
            value = value[part]
        return value

    count = 0
    for where in locations:
        for field in [None, *at(doc, where)]:
            changed = copy.deepcopy(doc)
            target = at(changed, where)
            if field is None:
                target["inventedField"] = True
            else:
                del target[field]
            require(not validator.is_valid(changed), f"unclosed schema at {where} {field}")
            count += 1
    for where, field, value in [
        (("run",), "schemaVersion", 2),
        (("run",), "status", "FULL"),
        (("run",), "status", "PASS"),
        (("run",), "scope", "DRAFT"),
        (("build",), "executedSha256", "bogus"),
        (("checks", "mutations", 0), "status", "SUCCESS"),
        (("checks", "tests", 0), "status", "PROVED"),
        (("diagnostics", 0), "logRef", "../secret.log"),
        (("diagnostics", 0), "severity", "high"),
        (("diagnostics", 0), "exit", 1),
        (("properties", 0), "proofStatus", "TESTED"),
        (("properties", 0), "testStatus", "OPEN"),
    ]:
        changed = copy.deepcopy(doc)
        at(changed, where)[field] = value
        require(not validator.is_valid(changed), f"invalid value accepted at {where} {field}")
        count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--refusal-fixture", type=Path)
    parser.add_argument("runs", nargs="*", type=Path)
    args = parser.parse_args()
    if not args.runs and not args.refusal_fixture:
        parser.error("supply at least one actual run or --refusal-fixture DIRECTORY")
    schema = parse(SCHEMA.read_bytes())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    if args.refusal_fixture:
        doc = validate(args.refusal_fixture, validator, True)
        count = negative_schema_controls(doc, validator)
        print(json.dumps({"schemaNegativeControls": count, "fixture": "refusal only"}))
    for root in args.runs:
        report = validate(root, validator)
        print(
            json.dumps(
                {"runId": report["run"]["runId"], "reportStatus": report["run"]["status"], "schemaVersion": 1}
            )
        )


if __name__ == "__main__":
    main()
