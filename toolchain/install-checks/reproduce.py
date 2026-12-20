"""N01 views of independent installed quickstarts, including release package comparison."""

import argparse
import copy
import os
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import audit
import ledger
from common import (
    REPO,
    canonical,
    capture,
    checksum,
    digest,
    direct,
    fresh,
    local,
    read,
    require,
    sha,
    token,
    write,
)

FILES = {"manifest", "archive", "sbom", "ir", "openapi", "claims", "decision", "published", "verdict"}
TESTS = {"response", "quickstart", "mutation"}
MUTATIONS = {
    "M-UNCHANGED": ("UNCHANGED", "PASSED"),
    "M-SYNTAX": ("SYNTAX", "INVALID"),
    "M-DEADLINE": ("INFRASTRUCTURE", "ERROR"),
}


def rows(items, key):
    index = {item[key]: item for item in items}
    require(len(items) == len(index) > 0, "duplicate or empty report collection")
    return index


def bind_actions(build, observations):
    expected = rows(list(observations.values()), "actionKey")
    actual = rows(build["actions"], "id")
    require(actual.keys() == expected.keys(), "substituted action IDs")
    for key, item in actual.items():
        event = expected[key]
        require(
            item["target"] == event["target"]
            and item["mnemonic"] == event["mnemonic"]
            and item["exit"] == event["exitCode"] == 0
            and item["logRef"] == "build/link/program/spawns.json"
            and item["inputsSha256"] == event["inputsSha256"]
            and canonical(item["outputs"]) == event["outputsSha256"],
            "unrelated action or modified input and output map",
        )
    proofs = [
        key
        for key, entry in actual.items()
        if entry["target"] == "//app:hello" and entry["mnemonic"] == "RattleTheorem"
    ]
    require(len(proofs) == 1, "missing application theorem")
    return proofs[0]


def claims(doc, theorem):
    checks = doc["checks"]
    source = "clauses/hello.txt"
    reference = direct(REPO / "toolchain/cli/inputs" / source)
    expected_hash = digest(reference.read_text().rstrip().encode())
    require(
        checks["required"] == checks["present"] == ["ExactResponse"]
        and not checks["missing"]
        and not checks["unexpected"]
        and not checks["bridge"]
        and checks["limitations"]
        and set(rows(checks["assumptions"], "id")) == {f"A{n:02}" for n in range(1, 7)},
        "changed required profile or missing trust boundaries",
    )
    endpoints = rows(doc["operations"], "operationId")
    require(
        set(endpoints) == {"hello", "openapi"}
        and endpoints["hello"]["properties"] == ["ExactResponse"]
        and not endpoints["openapi"]["properties"],
        "wrong operation-to-property map",
    )
    expected = {("hello", "ExactResponse"), ("hello", "HTTP_CONTENT"), ("openapi", "HTTP_CONTENT")}
    result = []
    for p in doc["properties"]:
        key = (p["operationId"], p["propertyId"])
        require(key in expected and p["testStatus"] == "PASS" and p["evidence"], "extra claim or no test")
        expected.remove(key)
        if p["propertyId"] == "ExactResponse":
            require(
                p["required"] is True
                and p["proofStatus"] == "PROVED"
                and p["actionId"] == theorem
                and p["automatic"] is True
                and p["symbol"] == "hello::hello"
                and p["clause"] == "result"
                and p["formulaSource"] == "authority/" + source + ":1:1"
                and p["clauseSha256"] == expected_hash
                and p["dependencies"]["authority/" + source] == sha(reference)
                and p["assumptions"]
                and p["dialect"]
                and p["operatorSemantics"]
                and p["checkedBody"]
                and all(
                    doc["inputs"]["files"][name] == checksum(val) for name, val in p["dependencies"].items()
                ),
                "unbound ExactResponse",
            )
        else:
            require(
                p["required"] is False
                and p["proofStatus"] == "UNVERIFIED"
                and p["actionId"] is None
                and p["clauseSha256"] is None,
                "HTTP credited as a formal theorem",
            )
        result.append({k: v for k, v in p.items() if k not in {"actionId", "evidence"}})
    require(not expected, "incomplete report claims")
    return {
        "operations": doc["operations"],
        "properties": result,
        "assumptions": checks["assumptions"],
        "limitations": checks["limitations"],
        "required": checks["required"],
        "requiredTests": checks["requiredTests"],
        "requiredMutations": checks["requiredMutations"],
    }


def decision(doc, state, run_id, elf, *, strict_receipt=None):
    checks, build, run = doc["checks"], doc["build"], doc["run"]
    # A subsequent dev can append its own proof-use receipt. When the
    # independently identified strict receipt is supplied, use that identity.
    receipt = state["checkerReceipts"][-1] if strict_receipt is None else strict_receipt
    require(
        run["runId"] == state["runId"] == run_id
        and run["schemaVersion"] == 1
        and run["commit"] == state["revision"]
        and run["profile"] == state["profile"] == "general-v1"
        and run["scope"] == "STANDALONE"
        and run["transport"] == "native"
        and run["target"] == "//app:hello"
        and run["status"] == "PASS"
        and not doc["diagnostics"]
        and doc["inputs"]["files"] == doc["inputs"]["after"] == state["inputs"] == state["after"]
        and doc["inputs"]["sha256"] == doc["inputs"]["afterSha256"] == canonical(state["inputs"])
        and checks["checkerReceipt"] == receipt
        and state["checkerReceipts"].count(receipt) == 1
        and build["typeStatus"] == build["safetyStatus"] == "PROVED"
        and build["exit"] == 0
        and build["axioms"] == []
        and build["publishedSha256"] == build["verdictSha256"] == build["executedSha256"] == elf,
        "report is not a current, fully executed standalone decision",
    )
    tests = rows(checks["tests"], "id")
    mutants = rows(checks["mutations"], "id")
    require(
        set(tests) == set(checks["requiredTests"]) == TESTS
        and len(tests) == len(checks["requiredTests"])
        and all(
            row["status"] == "PASS"
            and row["evidence"]
            and row["probeSha256"] is None
            and row["executedSha256"] in {None, elf}
            for row in tests.values()
        )
        and tests["quickstart"]["executedSha256"] == elf
        and set(mutants) == set(checks["requiredMutations"]) == set(MUTATIONS)
        and len(mutants) == len(checks["requiredMutations"])
        and all(
            (row["kind"], row["status"]) == MUTATIONS[key] and row["evidence"] for key, row in mutants.items()
        ),
        "wrong, repeated or incomplete standalone results",
    )
    return {
        "run": {
            k: run[k]
            for k in ("schemaVersion", "commit", "profile", "scope", "transport", "target", "status")
        },
        "build": {
            k: build[k] for k in ("labels", "typeStatus", "safetyStatus", "axioms", "exclusions", "exit")
        },
        "tests": {
            k: {"status": v["status"], "ranPublication": v["executedSha256"] == elf} for k, v in tests.items()
        },
        "mutations": {
            k: {name: v[name] for name in ("kind", "status", "propertyId", "goal", "witness")}
            for k, v in mutants.items()
        },
    }


def attribution(out, result, build, release):
    """Keep the original workflow identity separate from each signed job and session."""
    origin = build["runId"]
    if release["format"] == "proven.preflight.v1":
        return {"runId": origin}
    require(release["format"] == "proven.release.v1", "unknown build format")
    lane, host = read(out / "lane.json"), read(out / "host.json")
    role = result["job"]["job"]
    expected = {"installed": "build", "second": "repeat"}
    require(
        role in expected
        and lane["format"] == "proven.release.build.v1"
        and lane["buildReceiptSha256"] == result["buildReceiptSha256"]
        and lane["source"] == host["source"]
        and lane["source"]["revision"] == build["revision"]
        and lane["source"]["ref"] == build["ref"]
        and lane["source"]["runId"] == origin
        and lane["job"]["job"] == expected[role]
        and all(
            job["controller"] == build["revision"] and job["runId"] == origin
            for job in (lane["job"], host["job"], result["job"])
        )
        and host["job"]["job"] == role
        and result["session"] == token(origin + "-" + role),
        "unrelated builder or observed release session",
    )
    a = checksum(lane["runnerBootSha256"])
    b = checksum(host["runnerBootSha256"])
    require(a != b, "builder was the installation host")
    return {
        "runId": result["session"],
        "buildRunId": origin,
        "buildJob": expected[role],
        "builderBootSha256": a,
        "installerBootSha256": b,
        "laneSha256": sha(out / "lane.json"),
        "hostSha256": sha(out / "host.json"),
        "observationId": checksum(result["observationId"]),
    }


def project(root, assets, pin):
    checked = read(root / "audit-result.json", pin)
    require(
        checked["status"] == "CROSS_CHECKED" and checked["audit"]["exit"] == 0, "missing independent audit"
    )
    origin = checked["controllerResults"]["exercise"]
    file = local(root, origin["file"])
    out = file.parent
    result = read(file, origin["sha256"])
    release, build = audit.authenticate(
        out, assets, checked["buildReceiptSha256"], checked["fixtureSha256"], result
    )
    require(
        build == checked["build"] and release["source"]["revision"] == checked["sourceRevision"],
        "foreign release or build",
    )
    merged = read(root / "ledger.json", checked["audit"]["ledgerSha256"])
    links = ledger.actions(out)
    require(links == read(out / "actions.json", result["actionsSha256"]), "actions changed after audit")
    action = links["prove"]
    run_id = token(action["runId"])
    directory = out / "exercise-state/guest/my-api/out" / run_id
    proof = merged["actions"]["prove"]
    require(proof["runId"] == run_id and proof["events"] == action["events"], "changed execution subject")
    for name, reference in action["files"].items():
        require(
            ledger.reference(root, local(out, reference["file"])) == proof["files"][name],
            "different proof evidence",
        )
    record = read(directory / "state.json", action["files"]["state"]["sha256"])
    doc = read(directory / "report.json")
    captured = out / "exercise/result/capture"
    steps = rows(read(captured / "session.json", result["sessionSha256"])["steps"], "name")
    cli = read(captured / "report/stdout", steps["report"]["stdoutSha256"])
    require(
        cli["complete"] is True
        and cli["decision"] == "PASS"
        and cli["exit"] == 0
        and cli["runId"] == run_id
        and cli["invocationId"] == doc["run"]["invocationId"]
        and cli["sha256"] == action["verifiedElfSha256"]
        and cli["data"]["report"] == doc
        and sha(local(directory, doc["checks"]["checkerReceipt"])) == action["files"]["strict"]["sha256"],
        "strict report or checker receipt differs from the observed result",
    )
    theorem = bind_actions(doc["build"], proof["events"]["actions"])
    roster = claims(doc, theorem)
    summary = decision(doc, record, run_id, action["verifiedElfSha256"])
    for key in ("ir.json", "openapi.json"):
        for name in ("dev", "build", "repeat", "prove"):
            other = out / "exercise-state/guest/my-api/out" / token(links[name]["runId"])
            require(sha(other / key) == sha(directory / key), "unchanged commands produced different " + key)
    require(sha(directory / "openapi.json") == steps["dev"]["oasSha256"], "different served OpenAPI")
    return (
        {
            "manifest": out / "manifest.json",
            "archive": local(assets, release["archive"]["file"]),
            "sbom": out / "sbom.json",
            "ir": directory / "ir.json",
            "openapi": directory / "openapi.json",
            "verdict": local(root, proof["files"]["verdict"]["file"]),
            "published": local(root, proof["files"]["published"]["file"]),
        },
        roster,
        summary,
        build,
        release,
        run_id,
        attribution(out, result, build, release),
    )


def index(args):
    root = direct(args.root, True)
    direct(local(root, args.assets), True)
    material, roster, decision, build, release, proof, origin = project(
        root, local(root, args.assets), args.audit_sha256
    )
    for name, value in (("claims", roster), ("decision", decision)):
        material[name] = root / (name + ".json")
        write(material[name], value)
    files = {k: ledger.reference(root, path) for k, path in material.items()}
    require(set(files) == FILES, "missing N01 references")
    item = {
        **origin,
        "sourceRevision": build["revision"],
        "proofRunId": proof,
        "auditSha256": args.audit_sha256,
        "format": release["format"],
        "files": files,
    }
    value = write(root / "comparison.json", item)
    print("Index", root / "comparison.json", value)


def load(path, pin):
    entry = read(path, pin)
    folder = path.parent
    assets = local(folder, entry["files"]["archive"]["file"]).parent
    material, roster, choice, build, release, run_id, origin = project(folder, assets, entry["auditSha256"])
    require(
        entry["sourceRevision"] == build["revision"]
        and all(entry[key] == value for key, value in origin.items())
        and entry["format"] == release["format"]
        and entry["proofRunId"] == run_id
        and entry["files"].keys() == FILES,
        "changed N01 build",
    )
    for key, file in material.items():
        require(ledger.reference(folder, file) == entry["files"][key], "changed N01 reference " + key)
    for key, expected in (("claims", roster), ("decision", choice)):
        ref = entry["files"][key]
        require(read(local(folder, ref["file"]), ref["sha256"]) == expected, "substituted N01 view " + key)
    return entry, release


def description(record):
    """The preflight stem alone includes the originating workflow run."""
    output = copy.deepcopy(record)
    require(output["format"] == "proven.preflight.v1", "only preflight descriptions can be projected")
    output.pop("package")
    for key in ("archive", "sbom"):
        output[key].pop("file")
    for key in ("attempt", "run"):
        output["source"].pop(key)
    return output


def independence(a, b):
    require(
        a["runId"] != b["runId"]
        and a["proofRunId"] != b["proofRunId"]
        and a["format"] == b["format"]
        and a["sourceRevision"] == b["sourceRevision"],
        "not two independent captures of the same source and mode",
    )
    if a["format"] == "proven.release.v1":
        require(
            a["observationId"] != b["observationId"]
            and a["laneSha256"] != b["laneSha256"]
            and (a["buildRunId"], a["buildJob"]) != (b["buildRunId"], b["buildJob"])
            and len({row[k] for row in (a, b) for k in ("builderBootSha256", "installerBootSha256")}) == 4,
            "reused release host, builder or observation identity",
        )


def compare(args):
    first, second = args.first, args.second
    require(
        first.parent != second.parent
        and not first.parent.is_relative_to(second.parent)
        and not second.parent.is_relative_to(first.parent),
        "overlapping captures",
    )
    a, left = load(first, args.first_sha256)
    b, right = load(second, args.second_sha256)
    independence(a, b)
    require(
        (args.explanation is None) == (args.explanation_sha256 is None), "incomplete ELF difference review"
    )
    review = None
    if args.explanation is not None:
        review = read(args.explanation, args.explanation_sha256)
        evidence = review["evidence"]
        require(
            review["indices"] == [args.first_sha256, args.second_sha256]
            and review["reviewer"].strip()
            and review["reason"].strip()
            and sha(local(args.explanation.parent, evidence["file"])) == evidence["sha256"],
            "unbound ELF explanation",
        )
    out = fresh(args.out)
    result = out / "differences.json"
    if a["format"] == "proven.release.v1":
        argv = ["/usr/bin/python3", "-IB", REPO / "release/compare.py", first, second, result]
        if review is not None:
            argv.extend(["--application-elf-explanation", args.explanation])
        event = capture(out, "compare-release", argv, allow=(0, 3))
        differences = read(result)["differencesRequiringReview"]
        require(bool(differences) == bool(event["exit"]), "contradictory comparison status")
    else:
        errors = sorted(
            k
            for k in FILES - {"manifest", "verdict", "published"}
            if a["files"][k]["sha256"] != b["files"][k]["sha256"]
        )
        if description(left) != description(right):
            errors.append("manifest other than preflight attribution")
        if a["files"]["published"]["sha256"] != b["files"]["published"]["sha256"] and review is None:
            errors.append("unexplained application ELF")
        differences = errors
        write(
            result,
            {
                "first": a,
                "second": b,
                "differencesRequiringReview": errors,
                "review": review,
                "mode": "unsigned preflight only",
            },
        )
    print(result, sha(result))
    return 3 if differences else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="mode", required=True)
    view = actions.add_parser("index", allow_abbrev=False)
    view.add_argument("--root", type=Path, required=True)
    view.add_argument("--assets", required=True)
    view.add_argument("--audit-sha256", type=checksum, required=True)
    check = actions.add_parser("compare", allow_abbrev=False)
    check.add_argument("--out", type=Path, required=True)
    for key in ("first", "second", "explanation"):
        check.add_argument("--" + key, type=Path, required=key != "explanation")
        check.add_argument("--" + key + "-sha256", type=checksum, required=key != "explanation")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.mode == "index":
            index(args)
            return 0
        return compare(args)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, IndexError):
        traceback.print_exc()
        return 6


if __name__ == "__main__":
    sys.exit(main())
