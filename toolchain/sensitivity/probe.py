"""Isolated verifier sensitivity controls on a read-only operator checkout."""

from dataclasses import asdict
from pathlib import Path
import shutil
import sys
import tempfile
import traceback

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require
from toolchain.cli.prepare import snapshot, verified_cache
from toolchain.devtest.probe import tools
from toolchain.history.probe import GENERATOR, checked_test, observed
from toolchain.invoke import now, run, sha, write
from toolchain.m0.experiment import success
from toolchain.m0.warm import provenance, read
from toolchain.sensitivity.cases import CASES, HISTORY, INDUCTION, MAIN, PROOF, SHARED, SPEC, WITNESSES, prepare

COMPARISON = "engine::tests::sensitivity::authorized_comparison"
LOCK = REPO / "toolchain/library.lock.json"
PROJECTS = ("inventory", "echo")


def closure(name, trusted, reference):
    """Check that the reviewed claims and witnesses occur on the actual compiled path."""
    spec, proof, main = ((reference / rel).read_text() for rel in (SPEC, PROOF, MAIN))
    witnesses = trusted / "specs/Witnesses.antt"
    require(spec.count(witnesses.read_text().strip()) == 1 and proof.count(WITNESSES) == 1
            and main.count("ensures examples { specs.Coverage }") == 1, "disconnected Coverage")
    require(spec.count(SHARED) == 1 and "pub record G7Receipt" in spec
            and "specs.g7-certified" in proof and "specs.G7Receipt" in main,
            "disconnected shared theorem")
    if name == "inventory":
        require(spec.count(INDUCTION) == 1 and proof.count(HISTORY) == 1
                and main.count("ensures history { specs.History }") == 1
                and "Step s pair.0 pair.1 × Run pair.1.after xs t" in spec
                and "ensures step { specs.Step s cmd result }" in main, "disconnected induction")
        for marker in ("ValidStock Seed", "offer 1 3", "offer 1 10", "offer 2 4",
                       "offer 2 5 InsufficientStock Seed false", "offer 3 1 UnknownProduct Seed false",
                       "Run (stock_of 0 1000000)", "offer 2 1000000", "RefusedField", "RefusedLookup"):
            require(marker in witnesses.read_text(), f"missing protected witness {marker}")
    return dict(witnesses=sha(witnesses), spec=sha(reference / SPEC), proof=sha(reference / PROOF),
                main=sha(reference / MAIN), instance=sha(reference / "instance.json"))


def generate(work, project, name):
    trusted = REPO / "examples" / name
    frozen = observed(trusted)
    copy = project / "source"
    reference = project / "generated"
    shutil.copytree(trusted, copy)
    write(project / "source.json", frozen)
    require(frozen == observed(copy), "input copy drift")
    checked_test(work, project, "generate", GENERATOR, dict(
        PROVEN_G7_NATIVE="1", PROVEN_G7_PROJECT=str(copy), PROVEN_G7_POLICY=str(trusted),
        PROVEN_G7_OUTPUT=str(reference)))
    require(frozen == observed(copy) == observed(trusted), "source drift")
    files = observed(reference)
    require(files["app/specs/Generality.antt"] == sha(REPO / "framework/specs/Generality.antt")
            and files["openapi.json"] == files["app/src/openapi.json"], "wrong generated inputs")
    write(project / "generated.json", files)
    write(project / "closure.json", closure(name, trusted, reference))
    return files


def audit(work, folder, name, candidate, module=None):
    project = folder.parent
    stage = "after" if module else "before"
    output = folder / f"{stage}.report.json"
    job = dict(trusted=str(REPO / "examples" / name), reference=str(project / "generated"),
               candidate=str(candidate), files=str(project / "generated.json"), output=str(output))
    if module:
        job["workspace"] = str(module)
    request = folder / f"{stage}.json"
    write(request, job)
    checked_test(work, folder, stage, COMPARISON, {"PROVEN_COMPARISON_REQUEST": str(request)})
    report = read(output)
    require(report["reference"]["target"] == f"//app:{name}"
            and (report["build"] is None) == (module is None), "audit phase or target")
    if module:
        require(read(folder / "before.report.json") == report | dict(build=None), "different replay")
    return report


def linked(work, folder, area, name, candidate, clean, cache):
    lock = read(LOCK)
    module = area / "module"
    module.mkdir()
    shutil.copytree(candidate / "app", module / "app")
    for path in ("src", "proofs", "specs"):
        shutil.copytree(REPO / "runtime" / path, module / "runtime" / path)
    shutil.copyfile(REPO / "runtime/BUILD.bazel", module / "runtime/BUILD.bazel")
    for path in (".bazelversion", "MODULE.bazel.lock"):
        shutil.copyfile(REPO / path, module / path)
    source = (REPO / "MODULE.bazel").read_text()
    require(source.count('path = "upstream/rattle"') == 1, "unexpected upstream layout")
    (module / "MODULE.bazel").write_text(source.replace(
        'path = "upstream/rattle"', 'path = "../../upstream/rattle"'))
    shutil.copytree(work / "sensitivity-cache", area / "upstream-cache")
    require(snapshot(area / "upstream-cache") == cache, "different cold input cache")
    inputs = {k: observed(module / k) for k in ("app", "runtime")}
    require(inputs["app"] == observed(candidate / "app"), "wrong source")
    write(folder / "inputs.json", inputs)
    request = dict(workspace=str(module), home=str(area / "home"), evidence=str(folder / "link"),
                   compilerSha256=lock["compilerSha256"], libraryLock=str(LOCK), name=name,
                   cacheArchiveSha256=lock["cacheSha256"], inputs=str(folder / "inputs.json"),
                   tools=tools(work))
    if clean:
        expected = read(REPO / "examples" / name / "policy/unit.json") | read(REPO / "framework/runtime-tests.json")
        write(folder / "expected-tests.json", expected)
        request["tests"] = str(folder / "expected-tests.json")
    write(folder / "request.json", request)
    driver = "authorized_guest" if clean else "authorized_program_failure"
    try:
        checked_test(work, folder, "engine", "engine::tests::" + driver,
                     {"PROVEN_ENGINE_REQUEST": str(folder / "request.json")}, 2400)
    finally:
        for path in (".bazelrc", "MODULE.bazel"):
            if (module / path).is_file():
                shutil.copyfile(module / path, folder / path)
    require(inputs == read(folder / "link/inputs.json")
            and all(observed(module / part) == rows for part, rows in inputs.items()), "source drift")
    return module


def positive(work, folder, name, candidate, module, run_id):
    report = audit(work, folder, name, candidate, module)
    link = folder / "link"
    engine = read(link / "engine.json")
    require(engine["kind"] == "BUILT" and engine["tests"]
            and all(report["build"][k] == engine[k] for k in ("program", "tests")),
            "production engine and independent capture replay differ")
    binary = link / "products" / name
    verdict = binary.with_suffix(".verdict")
    checksum = engine["program"]["archivedSha256"]
    copy = module.parent / "launch"
    shutil.copyfile(binary, copy)
    require(sha(copy) == sha(binary) == checksum == sha(verdict), "ELF mismatch")
    copy.chmod(0o500)
    success(run(work, folder, "exercise", [
        "/usr/bin/python3", "-IB", REPO / "toolchain/sensitivity/exercise.py", name, run_id,
        copy, checksum, folder / "wire", candidate / "openapi.json",
    ], stdout=folder / "wire.json", seconds=300, env={}))
    wire = read(folder / "wire.json")
    require(wire["sha256"] == checksum and wire["runId"] == run_id and wire["name"] == name
            and wire["result"] == "PASS" and sha(copy) == sha(binary) == sha(verdict) == checksum,
            "running ELF did not match capture")
    return dict(sha256=checksum, wire=wire, audit=sha(folder / "after.report.json"),
                engine=sha(link / "engine.json"), invocation=engine["program"]["invocation"]["invocationId"])


def check_diagnostic(case, entries, sites):
    require(len(entries) == 1, f"ambiguous failure {case.name}")
    item = entries[0]
    span = item["generatedSpan"]
    require(item["phase"] == "proof" and item["logRef"] == "program/launch.log", "wrong phase")
    if case.goal is None:
        require(item["kind"] == "rejectedProof" and not item["goals"]
                and item["message"].startswith("expected type `")
                and "`, but this has type `" in item["message"]
                and span["path"] == SPEC and span["line"] == sites[SPEC]
                and span["column"] == 3 and span["endColumn"] == 5,
                "shared theorem application was not required at the edited site")
        return
    function, clause, statement = case.goal
    require(item["kind"] == "openGoal" and item["function"] == function
            and len(item["goals"]) == 1, f"wrong failed function {item['message']}")
    goal = item["goals"][0]
    if case.name == "witness-link":
        require(span["path"] == PROOF and span["line"] == sites[PROOF]
                and goal["id"] == "initial-returns-clause-examples", "unbound Coverage hole")
    else:
        require(span["path"] == MAIN and goal["line"] is not None, "missing goal source")
        if clause:
            require(goal["id"].endswith("-clause-" + clause), f"wrong clause {goal['id']}")
        else:
            require(goal["id"] == "returns", "wrong scan obligation")
    require(statement in goal["statement"], f"wrong obligation {goal['statement']}")


def negative(folder, case, sites):
    link = folder / "link"
    error = read(link / "engine.error.json")
    require(error["stage"] == "program" and error["exitCode"] == 1 and error["timeout"] is False
            and error["log"] == "program/launch.log"
            and not any((link / f).exists() for f in ("engine.json", "products", "tests", "dev")),
            "no authenticated full program rejection")
    diagnostic = link / "program/diagnostics.json"
    result = read(diagnostic)
    failed = result["failure"]
    target = "//app:" + case.project
    inputs = read(folder / "inputs.json")
    sources = {f"{p}/{k}": v for p, paths in inputs.items() for k, v in paths.items() if k != "BUILD.bazel"}
    require(failed["target"] == target and failed["compilerSha256"] == read(LOCK)["compilerSha256"]
            and failed["sources"] == sources and not failed["bodyFailed"]
            and result["upstreamReceiptSha256"] == sha(link / "upstream/receipt.json")
            and all(sha(link / k) == v for k, v in failed["logs"].items()), "compiler input mismatch")
    actions = failed["actions"]
    require(any(a["target"] == target and a["mnemonic"] == "RattleBodies" and a["exitCode"] == 0
                for a in actions), "no successful body")
    rejected = [a for a in actions if a["exitCode"] != 0]
    expected = {target, target + ".tests"} if failed["validationFailed"] else {target}
    require({a["target"] for a in rejected} == expected and len(rejected) == len(expected)
            and all(a["mnemonic"] == "RattleTheorem" and a["exitCode"] == 1 for a in rejected),
            "different failed producer")
    entries = result["diagnostics"]
    require(read(link / "observed.json") == entries, "engine and compiler observations differ")
    check_diagnostic(case, entries, sites)
    return dict(diagnostics=sha(diagnostic), sites=sites, invocation=failed["invocation"]["invocationId"],
                goals=entries[0]["goals"], message=entries[0]["message"], span=entries[0]["generatedSpan"])


def trial(work, folder, name, approved, case, cache, run_id):
    reference = folder.parent / "generated"
    candidate, sites = prepare(reference, folder, case) if case else (reference, {})
    changed = observed(candidate)
    require(changed.keys() == approved.keys()
            and {k for k in changed if changed[k] != approved[k]} == set(sites), "unexpected fixture diff")
    write(folder / "candidate.json", changed)
    write(folder / "expectation.json", dict(case=asdict(case) if case else None, sites=sites))
    violation = audit(work, folder, name, candidate)["violation"]
    if case:
        require(violation and violation["kind"] == case.binding, f"wrong binding refusal: {violation}")
    else:
        require(violation is None, f"unchanged source refused: {violation}")
    require(observed(reference) == approved and observed(candidate) == changed, "source drift before build")
    with tempfile.TemporaryDirectory(prefix="sensitivity-", dir=work) as directory:
        module = linked(work, folder, Path(directory), name, candidate, case is None, cache)
        detail = negative(folder, case, sites) if case else positive(work, folder, name, candidate, module, run_id)
    require(observed(reference) == approved and observed(candidate) == changed, "source drift after build")
    return dict(project=name, case=folder.name, runId=run_id, status="PASS", violation=violation,
                before=sha(folder / "before.report.json"), inputs=sha(folder / "inputs.json"), **detail)


def main():
    work = Path.cwd()
    evidence = work / "evidence"
    root = evidence / "sensitivity"
    root.mkdir()
    started = now()
    run_id = (evidence / "run-id").read_text().strip()
    lock = read(LOCK)
    reuse = provenance(lock, evidence / "upstream/spawns.json")
    require(read(evidence / "library.lock.json") == lock
            and read(evidence / "upstream/reuse.json") == reuse | dict(lockSha256=sha(LOCK)),
            "unrelated upstream replay")
    cache = verified_cache(REPO / "out/stdlib/library.tar.zst", lock["cacheSha256"], work / "sensitivity-cache")
    write(root / "cache.json", cache)
    success_rows, failures, ids = {}, [], set()
    for name in PROJECTS:
        project = root / name
        project.mkdir()
        try:
            approved = generate(work, project, name)
        except Exception:
            failures.append(name + "/generate")
            (project / "failure.log").write_text(traceback.format_exc())
            traceback.print_exc()
            continue
        for case in [None, *(c for c in CASES if c.project == name)]:
            folder = project / (case.name if case else "unchanged")
            folder.mkdir()
            key = f"{name}/{folder.name}"
            try:
                result = trial(work, folder, name, approved, case, cache, run_id)
                require(result["invocation"] not in ids, "reused invocation")
                ids.add(result["invocation"])
                write(folder / "result.json", result)
                success_rows[key] = sha(folder / "result.json")
                print(key, result["invocation"], "PASS", flush=True)
            except Exception:
                failures.append(key)
                (folder / "failure.log").write_text(traceback.format_exc())
                traceback.print_exc()
    require(len(success_rows) + len(failures) >= len(PROJECTS), "empty control set")
    expected = {f"{n}/unchanged" for n in PROJECTS} | {f"{c.project}/{c.name}" for c in CASES}
    passed = not failures and set(success_rows) == expected
    write(root / "summary.json", dict(runId=run_id, started=started, ended=now(),
          status="PASS" if passed else "FAIL", failures=failures, expected=sorted(expected), results=success_rows,
          revision=(evidence / "runner.txt").read_text().splitlines()[0], source=sha(evidence / "proven.sha256")))
    require(passed, f"incomplete or failed controls: {failures}")


if __name__ == "__main__":
    main()
