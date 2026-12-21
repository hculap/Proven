"""Appendix C structural checks, including successful original scope inside a public refusal."""

from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator

from files import checked_json, digest, encode, identity, parse, pin, read, require
from pages import Page


SCHEMA = Path(__file__).absolute().parents[2] / "schemas/report-v1.json"
SCHEMA_PIN = "fe302794531f581cb0edd09901ef7e7ea36a64edcfc73738f35f8d7e890e0bf3"
VIEWS = {"report.json", "report.md", "inputs.json", "diagnostics.jsonl"}
SI_KINDS = {
    "SI01": "HUMAN_REVIEW", "SI02": "FORMAL_PROOF", "SI03": "HUMAN_REVIEW",
    "SI04": "DISTRIBUTION", "SI05": "TIMING",
}
CONTROL = {
    "M-UNCHANGED": ("UNCHANGED", "PASSED"), "M-EXACT": ("SEMANTIC", "KILLED"),
    "M-SYNTAX": ("SYNTAX", "INVALID"), "M-DEADLINE": ("INFRASTRUCTURE", "ERROR"),
    "M-BIND": ("BINDING", "REJECTED"), "M-GUARD": ("GUARD", "REJECTED"),
}


@lru_cache(maxsize=1)
def schema():
    original = parse(read(SCHEMA, SCHEMA_PIN))
    Draft202012Validator.check_schema(original)
    return Draft202012Validator(original)


def keyed(items, key="id"):
    result = {v[key]: v for v in items}
    require(len(items) == len(result), "duplicate " + key)
    return result


def same(left, right, reason):
    # Reject true for 1, even inside objects outside the closed report schema.
    require(encode(left) == encode(right), reason)


def proofs(report, passed):
    data, b, r = report["inputs"], report["build"], report["run"]
    claims = [p for p in report["properties"] if p["proofStatus"] == "PROVED"]
    if not passed and not claims and "PROVED" not in (b["typeStatus"], b["safetyStatus"]):
        return
    elf = pin(b["publishedSha256"])
    require(data["files"] and data["files"] == data["after"] and
            elf == b["verdictSha256"] and not b["axioms"] and b["exit"] == 0,
            "stale or unverified published build")
    actions = keyed(b["actions"])
    main = {}
    for mnemonic in ("RattleTheorem", "RattleVerdict", "RattlePublish"):
        matching = [a for a in actions.values() if a["target"] == r["target"] and a["mnemonic"] == mnemonic]
        require(len(matching) == 1 and matching[0]["exit"] == 0, "missing or ambiguous " + mnemonic)
        main[mnemonic] = matching[0]
    for name in ("RattleVerdict", "RattlePublish"):
        require(elf in main[name]["outputs"].values(), "action and ELF disagree")
    for p in claims:
        require(p["actionId"] == main["RattleTheorem"]["id"]
                and p["automatic"] != bool(p["proofFile"])
                and p["dependencies"].items() <= data["files"].items(), "unbound proof")
    if passed:
        tests = report["checks"]["tests"]
        require(b["executedSha256"] == elf
                and {t["executedSha256"] for t in tests if t["executedSha256"]} == {elf}
                and all(t["probeSha256"] != elf for t in tests), "different tested program")


def reviews(checks):
    rows = keyed(checks["reviews"])
    require(rows.keys() == SI_KINDS.keys(), "wrong SI roster")
    for key, row in rows.items():
        addition = checks["additions"][key]
        require(row["kind"] == SI_KINDS[key] and row["status"] == addition["status"]
                and row["evidence"] == addition["evidence"], "contradictory SI review")
        if row["status"] == "PASS":
            require(checks["expanded"] == "PASS" and row["gap"] is None
                    and all(c.strip() for c in row["command"]), "unsubstantiated SI approval")


def audit(report):
    failure = next(schema().iter_errors(report), None)
    if failure:
        raise ValueError(f"report-v1 {failure.validator} at {failure.json_path}")
    r, c, data = report["run"], report["checks"], report["inputs"]
    # Report input maps omit LF. The external operator inventory includes LF.
    for key, name in (("files", "sha256"), ("after", "afterSha256")):
        require(digest(encode(data[key])[:-1]) == data[name], "input digest mismatch")
    present = {p["propertyId"] for p in report["properties"] if p["required"]}
    expected = set(c["required"])
    require(c["present"] == sorted(present) and c["missing"] == sorted(expected - present)
            and c["unexpected"] == sorted(present - expected), "required claim discrepancy")
    require(len({(p["operationId"], p["propertyId"]) for p in report["properties"]})
            == len(report["properties"]), "duplicate operation and claim")
    keyed(report["operations"], "operationId")
    keyed(c["assumptions"])
    reviews(c)
    for name, roster in (("tests", "requiredTests"), ("mutations", "requiredMutations")):
        require(sorted(keyed(c[name])) == sorted(c[roster]), "changed " + roster)
    status = r["status"]
    release = r["scope"] in ("PUBLIC_RELEASE", "NATIVE_RELEASE")
    # 'Original' describes ancestry. Only the current decision governs error exits.
    grant = status in ("PASS", "FULL", "PARTIAL")
    retained = c["original"] == "FULL" and not grant
    if release:
        require(status in ("FULL", "FAIL") and r["transport"] == "native"
                and c["original"] in ("FULL", "FAIL"), "unexpected release result")
        expansion = ("PASS" if status == "FULL" else "FAIL") if r["scope"] == "PUBLIC_RELEASE" else "NOT_RUN"
        require(c["expanded"] == expansion and (not retained or expansion == "FAIL"), "wrong release scope")
    else:
        require(c["original"] == c["expanded"] == "NOT_RUN"
                and status in ("WORKING", "REJECTED", "PASS"), "ordinary run grants a release")
    if status in ("FAIL", "REJECTED"):
        require(any(d["exit"] != 0 for d in report["diagnostics"]), "unexplained rejection")
    if grant:
        require(all(d["exit"] == 0 for d in report["diagnostics"]), "positive with errors")
    if grant or retained:
        require(present == expected and all(t["status"] == "PASS" for t in c["tests"]),
                "failed or incomplete protected evidence")
        require(all((not p["required"] or (p["testStatus"] == "PASS" and p["proofStatus"] == "PROVED"))
                    and (p["propertyId"] != "HTTP_CONTENT" or p["proofStatus"] == "UNVERIFIED")
                    for p in report["properties"]), "inaccurate proof scope")
        if r["scope"] != "STANDALONE":
            require(keyed(c["tests"])["T08"]["probeSha256"], "missing instrumented test")
        limits = " ".join(c["limitations"]).lower()
        require(all(word in limits for word in ("rust generator", "parsing", "evidence", "trusted", "antt")),
                "omitted trusted boundary")
    proofs(report, grant or retained)


def inventory_profile(report, extension):
    c = report["checks"]
    expected = {"get_inventory": {"V08", "V09", "V10"}, "health": set(), "openapi": set(),
                "reserve": {"V%02d" % n for n in range(1, 9)} | {"V10"}}
    if extension:
        expected["can_reserve"] = {"V08", "V10", "V11"}
    operations = keyed(report["operations"], "operationId")
    require(operations.keys() == expected.keys() and set.union(*expected.values()) == set(c["required"]),
            "wrong inventory claim set")
    for name, claims in expected.items():
        op = operations[name]
        rows = [p for p in report["properties"] if p["operationId"] == name]
        require(set(op["properties"]) == claims == {p["propertyId"] for p in rows if p["required"]}
                and any(p["propertyId"] == "HTTP_CONTENT" for p in rows), "wrong operation proof binding")
    require({"A%02d" % n for n in range(1, 7)} <= keyed(c["assumptions"]).keys(), "missing assumption")
    exact = keyed(c["mutations"])
    require(exact.keys() == CONTROL.keys(), "wrong mutation roster")
    for name, m in exact.items():
        actual = m["kind"], m["status"]
        if actual == ("GUARD", "KILLED") and name == "M-GUARD":
            require(m["goal"] and m["propertyId"] in c["required"] and m["witness"], "unexplained guard")
        else:
            require(actual == CONTROL[name], "incorrect mutation classification")
    m = exact["M-EXACT"]
    require(m["propertyId"] == "V03" and m["goal"] == "returns-then-id-eq1-clause-balance"
            and m["witness"] and m["diff"], "wrong semantic kill")
    w = parse(m["witness"].encode())
    same([w["propertyId"], w["request"], w["before"], w["expected"]["stock"],
          w["mutantStock"], w["violatedEquality"]],
         ["V03", {"id": 1, "quantity": 3}, [10, 4], [7, 4], [10, 4], {"left": 13, "right": 10}],
         "different PRD balance witness")
    if not extension:
        require(c["requiredTests"] == [f"T{n:02}" for n in range(1, 13)], "wrong PR checks")


def read_view(folder, files):
    """folder holds the original four sidecars. files addresses their full original tree."""
    report = checked_json(folder, files, "report.json")
    require(encode(report, ordered=True) == read(folder / "report.json", files["report.json"]),
            "noncanonical report")
    audit(report)
    for name, expected in (
        ("inputs.json", encode(report["inputs"], ordered=True)),
        ("diagnostics.jsonl", b"".join(encode(d, ordered=True) for d in report["diagnostics"])),
    ):
        require(read(folder / name, files[name]) == expected, "different " + name)
    page = Page(read(folder / "report.md", files["report.md"]))
    links = page.compare(report)
    require(links <= files.keys(), "unresolved report link")
    for row in report["run"]["linkedRuns"]:
        require(files[row["evidence"]] == row["reportSha256"], "linked report changed")
    return report


def summary(report, files):
    run, c = report["run"], report["checks"]
    absent = {}
    for review in c["reviews"]:
        missing = [k for k in ("reviewer", "command", "revision", "runId", "evidence") if not review[k]]
        if missing:
            absent[review["id"]] = missing
    return {"runId": run["runId"], "scope": run["scope"], "reportedStatus": run["status"],
            "original": c["original"], "expanded": c["expanded"], "filesSha256": identity(files),
            "viewSha256": {name: files[name] for name in sorted(VIEWS)}, "siMissing": absent}
