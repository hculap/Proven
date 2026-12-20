"""Recheck a complete authenticated acquisition, offline. No application or compiler execution."""

import argparse
import base64
from dataclasses import asdict
import json
from pathlib import Path
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "tests")]
from general.cases import coverage, vectors
from general.expect import exact_response
from wire.corpus import inventory, journey, schema
from wire.response import check_response

from toolchain.actions import require
from toolchain.cli.prepare import checksums, relative
from toolchain.m0.library import checked_files
from toolchain.sensitivity.probe import (
    CASES, LOCK, PROJECTS, closure, negative, observed, prepare, read, sha,
)


def requests(name, oas):
    """Repeat the comparisons using approved vectors instead of expected fields in the log."""
    if name == "echo":
        probes = vectors()
        coverage(probes)
        return [[schema("schema", oas), *probes]]
    path = list(journey(oas))
    rest = [path.pop()]
    for n, (item, q) in enumerate([(1, 11), (2, 5), (3, 1), (1, 10), (1, None),
                                    (2, None), (2, 4), (1, 1), (1, None), (2, None)]):
        rest.append(inventory(f"boundary-{n}", rest[-1].stock, item, q))
    return [path, rest]


def compare_exchange(row, case, name):
    require(row["case"] == case.name and row["matched"] is True
            and base64.b64decode(row["requestBase64"], validate=True) == case.wire,
            "different request")
    body = check_response(case, base64.b64decode(row["responseBase64"], validate=True))
    if name == "echo" and not case.head and isinstance(case.body, dict):
        exact_response(body, case.body)


def wire(folder, name, run_id, checksum, oas):
    sessions = requests(name, oas)
    index, member, confirmed = 0, None, False
    seen = set()
    for line in (folder / "wire/events.jsonl").read_text().splitlines():
        row = json.loads(line)
        require(row["runId"] == run_id and row["suite"] == "sensitivity"
                and index < len(sessions), "mixed wire events")
        event = row["event"]
        if event == "launch":
            require(member is None and row["pid"] not in seen and row["role"] == "production"
                    and row["sha256"] == checksum, "distinct production process required")
            member, confirmed = row["pid"], False
            seen.add(member)
            expected = iter(sessions[index])
        require(member is not None and row["pid"] == member, "different server identity")
        if event == "live-identity":
            require(row["sha256"] == checksum and row["role"] == "production", "changed process")
            confirmed = True
        elif event == "exchange":
            require(confirmed, "unverified server")
            compare_exchange(row, next(expected), name)
        elif event == "stop":
            require(confirmed and next(expected, None) is None, "unfinished session")
            member = None
            index += 1
    require(index == len(sessions) and member is None, "missing session")
    result = dict(name=name, runId=run_id, sha256=checksum, exchanges=sum(map(len, sessions)),
                  sessions=len(sessions), result="PASS")
    require(result == read(folder / "wire.json"), "inconsistent wire transcript")
    return result


def logs(link, records):
    for record in records:
        require(record["logs"] and all(sha(link / relative(path)) == digest
                                       for path, digest in record["logs"].items()), "changed action log")


def corroborate(folder, case, sites):
    link = folder / "link"
    failure = read(link / "program/diagnostics.json")["failure"]
    logs(link, [failure])
    detail = negative(folder, case, sites)
    span = detail["span"]
    file = relative(span["path"])
    source = folder / "input" / file
    require(sha(source) == failure["sites"][file], "compiler did not consume this diagnostic source")
    lines = source.read_text().splitlines()
    excerpt = f"{span['line']} | {lines[span['line'] - 1]}"
    transcript = failure["transcript"]
    raw = (link / "program/launch.log").read_text()
    observations = read(link / "observed.json")
    supplemental = failure.get("validationTranscript")
    copies = 2 if failure["validationFailed"] and supplemental is None else 1
    require(excerpt in transcript and transcript.startswith(observations[0]["details"])
            and transcript.endswith("\n\nfound 1 error\n") and raw.count(transcript) == copies,
            "missing or conflicting process diagnostics")
    if supplemental is not None:
        require(failure["validationFailed"] and len(observations) == 2
                and supplemental == transcript.removesuffix("found 1 error\n")
                + observations[1]["details"] + "\nfound 2 errors\n" and raw.count(supplemental) == 1,
                "missing or conflicting validation diagnostics")
    return detail


def positive(folder, name, run_id, inputs, oas):
    link = folder / "link"
    target = "//app:" + name
    before, after = (read(folder / f"{step}.report.json") for step in ("before", "after"))
    engine = read(link / "engine.json")
    p, t = engine["program"], engine["tests"]
    require(before["violation"] is None and before == after | {"build": None}
            and after["build"] == {"program": p, "tests": t} and engine["kind"] == "BUILT"
            and engine["upstream"] == read(link / "upstream/receipt.json"), "inconsistent positive capture")
    logs(link, [p, t])
    expected = read(REPO / "examples" / name / "policy/unit.json") | read(REPO / "framework/runtime-tests.json")
    require(expected == read(folder / "expected-tests.json") and t["suites"].keys() == expected.keys()
            and all(sorted(expected[k]) == sorted(suite["passed"]) for k, suite in t["suites"].items()),
            "missing or extra native test")
    sources = {f"{p}/{k}": digest for p, files in inputs.items()
               for k, digest in files.items() if k != "BUILD.bazel"}
    require(p["sources"] == sources and p["target"] == target
            and p["compilerSha256"] == read(LOCK)["compilerSha256"]
            and p["libraryLockSha256"] == sha(LOCK)
            and t["programInvocation"] == p["invocation"]["invocationId"], "different proof or tests")
    product = "bazel-out/k8-fastbuild/bin/app/" + name
    elf = link / "products" / name
    checksum = p["archivedSha256"]
    require(sha(elf) == sha(elf.with_suffix(".verdict")) == checksum == t["programElfSha256"]
            == p["products"][product] == p["products"][product + ".verdict"]
            and not elf.with_suffix(".verdict.axioms").exists(), "verdict and ELF differ")
    phases = {(a["target"], a["mnemonic"]) for a in p["actions"]}
    require(all(a["exitCode"] == 0 and a["runner"] in ("processwrapper-sandbox", "linux-sandbox")
                for a in p["actions"]) and (target + ".tests", "RattleTheorem") in phases
            and all((target, step) in phases for step in
                    ("RattleBodies", "RattleTheorem", "RattleVerdict", "RattlePublish")),
            "missing actual compiler or publication action")
    return dict(sha256=checksum, wire=wire(folder, name, run_id, checksum, oas),
                audit=sha(folder / "after.report.json"), engine=sha(link / "engine.json"),
                invocation=p["invocation"]["invocationId"])


def verify_project(root, name, run_id, evidence):
    project = root / name
    reference = project / "generated"
    approved = observed(reference)
    trusted = REPO / "examples" / name
    require(approved == read(project / "generated.json")
            and observed(trusted) == read(project / "source.json") == observed(project / "source")
            and closure(name, trusted, reference) == read(project / "closure.json"),
            "source, regeneration or witness drift")
    runtime = {p: d for p, d in observed(REPO / "runtime").items()
               if p.startswith(("src/", "proofs/", "specs/")) or p == "BUILD.bazel"}
    baseline = read(project / "unchanged/before.report.json")["reference"]
    require(baseline["target"] == "//app:" + name and baseline["variant"] == "production"
            and baseline["files"] == approved and not baseline["predecessors"]
            and baseline["declarationSha256"] == sha(trusted / "api.toml")
            and baseline["instanceSha256"] == approved["instance.json"], "inconsistent route receipt")
    for case in [None, *(c for c in CASES if c.project == name)]:
        folder = project / (case.name if case else "unchanged")
        candidate = folder / "input" if case else reference
        sites = {}
        if case:
            with tempfile.TemporaryDirectory() as area:
                fresh, sites = prepare(reference, Path(area), case)
                require(observed(fresh) == observed(candidate) and (folder / "change.diff").read_bytes()
                        == (Path(area) / "change.diff").read_bytes(), "unauthorized edit")
        expectation = json.loads(json.dumps(asdict(case))) if case else None
        require(read(folder / "expectation.json") == dict(case=expectation, sites=sites)
                and observed(candidate) == read(folder / "candidate.json"), "control drift")
        inputs = {"app": observed(candidate / "app"), "runtime": runtime}
        require(read(folder / "inputs.json") == inputs == read(folder / "link/inputs.json"), "unrelated build inputs")
        before = read(folder / "before.report.json")
        violation = before["violation"]
        require(before["build"] is None and before["reference"] == baseline
                and (violation["kind"] == case.binding if case else violation is None),
                "different binding comparison")
        upstream = read(folder / "link/upstream/receipt.json")
        logs(folder / "link", [upstream])
        require(upstream["compilerSha256"] == read(LOCK)["compilerSha256"]
                and upstream["cacheArchiveSha256"] == read(LOCK)["cacheSha256"]
                and upstream["libraryLockSha256"] == sha(LOCK), "unrelated library")
        if case:
            detail = corroborate(folder, case, sites)
        else:
            detail = positive(folder, name, run_id, inputs, (reference / "openapi.json").read_bytes())
        result = dict(project=name, case=folder.name, runId=run_id, status="PASS", violation=violation,
                      before=sha(folder / "before.report.json"), inputs=sha(folder / "inputs.json"), **detail)
        require(read(folder / "result.json") == result, "inconsistent control result")
        key = f"{name}/{folder.name}"
        evidence[key] = dict(digest=sha(folder / "result.json"), invocation=result["invocation"],
                             inputs=result["inputs"], sha256=result.get("sha256"),
                             diagnostics=result.get("diagnostics"))


def recheck(review, measurement):
    require(measurement["repository"] == "hculap/Proven"
            and sha(review / "checksums.txt") == measurement["checksumsSha256"], "unverified archive")
    checks = checked_files(review)
    run_id = measurement["runId"]
    evidence = review / "evidence"
    require(checks["proven.sha256"] == measurement["inputsSha256"]
            and checks["library.lock.json"] == sha(LOCK)
            and (evidence / "run-id").read_text().strip() == run_id
            and (evidence / "runner.txt").read_text().splitlines()[:3]
            == [measurement["commit"], str(measurement["run"]), str(measurement["attempt"])],
            "revision or input mismatch")
    sources = checksums(evidence / "proven.sha256")
    for path, expected in sources.items():
        if path.startswith(("tests/wire/", "tests/general/", "examples/inventory/", "examples/echo/",
                            "framework/", "runtime/")) or path in (
                "toolchain/sensitivity/cases.py", "toolchain/sensitivity/probe.py",
                "toolchain/sensitivity/exercise.py", "toolchain/sensitivity/diagnostics.py"):
            require(sha(REPO / path) == expected, f"authority drift {path}")
    root = evidence / "sensitivity"
    report = read(root / "summary.json")
    require(report["status"] == "PASS" and not report["failures"]
            and report["revision"] == measurement["commit"] and report["runId"] == run_id
            and report["source"] == measurement["inputsSha256"], "stale or incomplete controls")
    rows = {}
    for name in PROJECTS:
        verify_project(root, name, run_id, rows)
    require(report["expected"] == sorted(rows)
            and report["results"] == {k: v["digest"] for k, v in rows.items()}
            and len({r["invocation"] for r in rows.values()}) == len(rows), "missing or mixed actions")
    return dict(runId=run_id, revision=report["revision"], summary=sha(root / "summary.json"),
                checksums=measurement["checksumsSha256"], observations=rows, status="PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("review", type=Path)
    parser.add_argument("measurement", type=Path, help="trusted external cycle/measurement.py receipt")
    args = parser.parse_args()
    print(json.dumps(recheck(args.review.resolve(strict=True), read(args.measurement)), sort_keys=True, indent=2))
