"""Reconcile the archived member-name evidence without executing the measured application."""

import argparse
import json
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "tests")]
from membernames.observe import MODE, ROUTES, replay, schema
from toolchain.actions import require, sha
from toolchain.cli.prepare import checksums
from toolchain.cycle.measurement import capture
from toolchain.history.probe import BUILD, GENERATOR, observed
from toolchain.invoke import write
from toolchain.m0.library import WORK, checked_files
from toolchain.m0.warm import provenance, read
from toolchain.membernames.reader import selection
from toolchain.sensitivity.probe import COMPARISON, LOCK, closure
from toolchain.sensitivity.recheck import logs

NAME = "membernames"
TRUSTED = REPO / "tests/membernames/project"
TARGET = "//app:" + NAME


def before(folder):
    candidate = folder / "candidate"
    files = observed(candidate)
    require(files == observed(folder / "reference") == read(folder / "files.json")
            and files["app/src/openapi.json"] == files["openapi.json"]
            == "c3ff22f325abcc67674a3563803749f3bfc4f3d14ea6e0debda17e0755c0f116"
            and (candidate / "openapi.json").stat().st_size == 10206
            and sha(folder / "source.json") == "7a032d69974d0a1f68aba84e93444e319877502a13bcaba35b9aa8f56fff7008"
            and files["app/specs/Generality.antt"] == sha(REPO / "framework/specs/Generality.antt")
            and read(folder / "source.json") == observed(TRUSTED) == observed(folder / "source"),
            "source or generation drift")
    audit = read(folder / "before.report.json")
    reference = audit["reference"]
    require(audit["violation"] is None and audit["build"] is None
            and reference["target"] == TARGET and reference["variant"] == "production"
            and reference["files"] == files and reference["instanceSha256"] == files["instance.json"]
            and reference["declarationSha256"] == sha(TRUSTED / "api.toml")
            and not reference["predecessors"], "unrelated project binding")
    api = tomllib.loads((TRUSTED / "api.toml").read_text())
    require(api["enum"] == {"Mode": ["ok", MODE]} and api["model"] == dict(
        EdgeMember={"k" * 256: "bool"}, WideMember={"k" * 257: "bool"},
        ScalarValues=dict(text="string", mode="Mode")), "changed fields")
    instance = read(candidate / "instance.json")
    require(instance["shared"] == ["U01", "U02", "U03"] and not instance["predecessors"]
            and instance["trace"] is False, "wrong proof suite")
    rows = {r["operationId"]: r for r in instance["operations"]}
    require(len(rows) == len(instance["operations"]) == len(ROUTES) + 1 and rows["openapi"]["kind"] == "schema",
            "operation set")
    spec = (candidate / "app/specs/Lib.antt").read_text()
    main = (candidate / "app/src/main.rt").read_text()
    for path, (op, model) in ROUTES.items():
        row = rows[op]
        require(api["route"][op] == dict(post=path, body=model, ok=model, access="none")
                and row["body"] == row["response"] == model
                and row["instantiation"] == "g7-local-" + op
                and spec.count(f"pub g7-local-{op} :") == 1
                and main.count("ensures exact { specs." + op.title() + "Equal a.now result }") == 1,
                "disconnected " + op)
    for part in ("Contract", "Models", "Witnesses"):
        require(spec.count((TRUSTED / f"specs/{part}.antt").read_text().strip()) == 1, part)
    schema((candidate / "openapi.json").read_bytes())
    closure(NAME, TRUSTED, candidate)
    return audit


def program(folder):
    """Recheck the receipts for the exact generated program and test suite."""
    clean = before(folder)
    link = folder / "link"
    engine = read(link / "engine.json")
    proof, tests, library = engine["program"], engine["tests"], engine["upstream"]
    require(engine["kind"] == "BUILT" and library == read(link / "upstream/receipt.json")
            and read(folder / "after.report.json") == clean | {"build": dict(program=proof, tests=tests)},
            "independent post-build replay disagrees")
    lock = read(LOCK)
    logs(link, [proof, tests, library])
    runtime = {k: v for k, v in observed(REPO / "runtime").items()
               if k.startswith(("src/", "proofs/", "specs/")) or k == "BUILD.bazel"}
    case = selection()
    require(case == read(folder / "reader.json"), "wrong recorded reader")
    runtime["src/json/reader.rt"] = case["stagedSha256"]
    inputs = dict(app=observed(folder / "candidate/app"), runtime=runtime)
    sources = {f"{p}/{k}": digest for p, files in inputs.items()
               for k, digest in files.items() if k != "BUILD.bazel"}
    require(inputs == read(folder / "inputs.json") == read(link / "inputs.json")
            and proof["sources"] == sources and proof["target"] == TARGET
            and library["compilerSha256"] == proof["compilerSha256"] == lock["compilerSha256"]
            and library["libraryLockSha256"] == proof["libraryLockSha256"] == sha(LOCK)
            and library["cacheArchiveSha256"] == lock["cacheSha256"], "unrelated build inputs")
    phases = [(a["target"], a["mnemonic"]) for a in proof["actions"]]
    require(all(a["exitCode"] == 0 and a["runner"] in ("processwrapper-sandbox", "linux-sandbox")
                for a in proof["actions"]) and phases.count((TARGET + ".tests", "RattleTheorem")) == 1
            and all(phases.count((TARGET, step)) == 1 for step in
                    ("RattleBodies", "RattleTheorem", "RattleVerdict", "RattlePublish")),
            "missing or repeated production proof actions")
    expected = read(TRUSTED / "policy/unit.json") | read(REPO / "framework/runtime-tests.json")
    require(expected == read(folder / "expected-tests.json") and tests["suites"].keys() == expected.keys()
            and all(sorted(expected[k]) == sorted(suite["passed"]) for k, suite in tests["suites"].items())
            and tests["programInvocation"] == proof["invocation"]["invocationId"],
            "test suite drift")
    product = "bazel-out/k8-fastbuild/bin/app/" + NAME
    elf = link / "products" / NAME
    digest = proof["archivedSha256"]
    require(sha(elf) == sha(elf.with_suffix(".verdict")) == digest == tests["programElfSha256"]
            == proof["products"][product] == proof["products"][product + ".verdict"]
            and not elf.with_suffix(".verdict.axioms").exists(), "verdict and ELF differ")
    return elf, digest


def result(folder):
    _, digest = program(folder)
    evidence = folder.parent
    run_id = (evidence / "run-id").read_text().strip()
    wire = replay(folder / "wire/events.jsonl", run_id, digest,
                  (folder / "candidate/openapi.json").read_bytes())
    require(wire == read(folder / "wire.json"), "wire summary differs from raw records")
    engine = read(folder / "link/engine.json")
    return dict(status="OBSERVED", runId=run_id, revision=(evidence / "runner.txt").read_text().splitlines()[0],
                reader=read(folder / "reader.json"),
                source=sha(evidence / "proven.sha256"), sha256=digest,
                invocation=engine["program"]["invocation"]["invocationId"],
                engine=sha(folder / "link/engine.json"), audit=sha(folder / "after.report.json"),
                wire=wire, eventsSha256=sha(folder / "wire/events.jsonl"))


def commands(folder):
    """The Rust libtest runner returns success even for filters that match nothing."""
    for role, name in (("generate-reference", GENERATOR), ("generate-candidate", GENERATOR),
                       ("before", COMPARISON), ("engine", BUILD),
                       ("after", COMPARISON), ("exercise", None)):
        command = read(folder / f"{role}.command.json")
        status = read(folder / f"{role}.metrics.json")
        log = folder / f"{role}.log"
        require(command["cwd"] == str(WORK) and status["timeout"] is False
                and status["exitCode"] == 0 and status["logSha256"] == sha(log)
                and (folder / f"{role}.exit").read_text() == "0\n", f"unsuccessful {role}")
        if name:
            require(command["argv"] == [str(WORK / "engine-tests"), "--ignored", "--exact", name,
                                       "--nocapture"] and f"test {name} ..." in log.read_text()
                    and "test result: ok. 1 passed; 0 failed; 0 ignored;" in log.read_text(),
                    f"skipped {role}")
        else:
            evidence = WORK / "evidence" / NAME
            summary = read(folder / "wire.json")
            require(status["stdoutSha256"] == sha(folder / "wire.json") and command["argv"] == [
                "/usr/bin/python3", "-IBS", str(WORK.parents[1] / "tests/membernames/observe.py"),
                summary["runId"], str(WORK / NAME / "launch"), summary["sha256"],
                str(evidence / "wire"), str(evidence / "candidate/openapi.json"),
            ], "wrong capture command or output")


def recheck(root, receipt):
    review = root / "review"
    evidence = review / "evidence"
    require(receipt["repository"] == "hculap/Proven" and receipt["branch"] == "feat/proven-native"
            and receipt["workflow"] == ".github/workflows/membernames.yml" and receipt["attempt"] == 1
            and receipt["artifact"]["name"] == "membernames-1"
            and receipt["checksumsSha256"] == sha(review / "checksums.txt")
            and receipt["archiveSha256"] == sha(root / "original/membernames.tar.zst"),
            "different operator or archive")
    hashes = checked_files(review)
    require(receipt["runId"] == f"gh-{receipt['run']}-1" == (evidence / "run-id").read_text().strip()
            and (evidence / "runner.txt").read_text().splitlines()[:3]
            == [receipt["commit"], str(receipt["run"]), "1"]
            and hashes["proven.sha256"] == receipt["inputsSha256"]
            and (evidence / "controller-status.log").read_bytes() == b"", "revision or input mismatch")
    inputs = checksums(evidence / "proven.sha256")
    for name in ("compiler.lock.json", "library.lock.json"):
        require(hashes[name] == inputs["toolchain/" + name] == sha(REPO / "toolchain" / name),
                "pin drift " + name)
    for name, digest in inputs.items():
        if name.startswith(("tests/membernames/", "toolchain/membernames/", "framework/", "runtime/",
                            "tests/wire/", "tests/general/", "tools/proven/src/")) or name in (
                ".github/workflows/membernames.yml", "toolchain/sensitivity/probe.py",
                "toolchain/sensitivity/recheck.py", "toolchain/history/probe.py",
                "toolchain/cycle/measurement.py", "toolchain/cli/prepare.py", "toolchain/guest.sh"):
            require(sha(REPO / name) == digest, f"source drift {name}")
    reuse = provenance(read(LOCK), evidence / "upstream/spawns.json")
    require(read(evidence / "upstream/reuse.json") == reuse | {"lockSha256": sha(LOCK)}
            and receipt["reuse"] == reuse["counts"] and receipt["compilerSha256"] == read(LOCK)["compilerSha256"],
            "upstream provenance mismatch")
    folder = evidence / NAME
    commands(folder)
    summary = result(folder)
    require(summary == read(folder / "summary.json"), "wrong published decision")
    return dict(**summary, summarySha256=sha(folder / "summary.json"),
                receiptSha256=sha(root / "measurement.json"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    methods = parser.add_subparsers(dest="method", required=True)
    fetch = methods.add_parser("fetch")
    fetch.add_argument("run", type=int)
    fetch.add_argument("commit")
    fetch.add_argument("dest", type=Path)
    offline = methods.add_parser("offline")
    offline.add_argument("dest", type=Path)
    offline.add_argument("receipt_sha256")
    args = parser.parse_args()
    root = args.dest.absolute()
    record = root / "measurement.json"
    if args.method == "fetch":
        write(record, capture(args.run, args.commit, root, NAME))
    else:
        require(sha(record) == args.receipt_sha256, "unauthenticated measurement")
    print(json.dumps(recheck(root, read(record)), indent=2, sort_keys=True))
