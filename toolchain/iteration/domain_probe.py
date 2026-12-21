"""Private hosted guest. Exercise one reviewed domain view without latency or release credit."""

import shutil
import sys
import traceback
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.cli.prepare import relative, verified_cache
from toolchain.devtest.probe import tools
from toolchain.history.probe import BUILD, GENERATOR, checked_test, observed
from toolchain.invoke import write
from toolchain.m0.warm import provenance, read
from toolchain.sensitivity.probe import COMPARISON, LOCK, closure

LIMITS = {"baseline": 4, "edited": 6, "repair": 8}
NAME = "admission"
TARGET = "//app:" + NAME


def audit(work, folder, trusted, workspace=None):
    stage = "after" if workspace else "before"
    output = folder / f"{stage}.report.json"
    job = {"trusted": str(trusted), "reference": str(folder / "reference"),
               "candidate": str(folder / "candidate"), "files": str(folder / "files.json"), "output": str(output)}
    if workspace:
        job["workspace"] = str(workspace)
    request = folder / f"{stage}.json"
    write(request, job)
    checked_test(work, folder, stage, COMPARISON, {"PROVEN_COMPARISON_REQUEST": str(request)})
    report = read(output)
    ref = report["reference"]
    require(report["violation"] is None and (report["build"] is None) == (workspace is None)
            and ref["target"] == TARGET and ref["variant"] == "production" and not ref["predecessors"]
            and ref["files"] == read(folder / "files.json")
            and ref["declarationSha256"] == sha(trusted / "api.toml"), "binding audit")
    return report


def generate(work, folder, trusted, limit):
    inputs = observed(trusted)
    write(folder / "source.json", inputs)
    source = shutil.copytree(trusted, folder / "source")
    require(observed(source) == inputs and f"Threshold = {limit}" in
            (source / "specs/Contract.antt").read_text().splitlines(), "wrong input view")
    for role, project in (("reference", trusted), ("candidate", source)):
        checked_test(work, folder, "generate-" + role, GENERATOR, {
            "PROVEN_G7_NATIVE": "1", "PROVEN_G7_PROJECT": str(project), "PROVEN_G7_POLICY": str(trusted),
            "PROVEN_G7_OUTPUT": str(folder / role)})
    candidate = folder / "candidate"
    files = observed(folder / "reference")
    require(files == observed(candidate) and files["openapi.json"] == files["app/src/openapi.json"]
            and files["app/specs/Generality.antt"] == sha(REPO / "framework/specs/Generality.antt")
            and inputs == observed(source) == observed(trusted), "generation drift")
    write(folder / "files.json", files)
    write(folder / "closure.json", closure(NAME, trusted, candidate))
    return audit(work, folder, trusted)


def build(work, folder, expected, lock):
    area = work / NAME
    cache = verified_cache(REPO / "out/stdlib/library.tar.zst", lock["cacheSha256"], area / "upstream-cache")
    write(folder / "cache.json", cache)
    module = area / "module"
    module.mkdir()
    shutil.copytree(folder / "candidate/app", module / "app")
    for path in ("src", "proofs", "specs"):
        shutil.copytree(REPO / "runtime" / path, module / "runtime" / path)
    for path in ("runtime/BUILD.bazel", ".bazelversion", "MODULE.bazel.lock"):
        shutil.copyfile(REPO / path, module / path)
    source = (REPO / "MODULE.bazel").read_text()
    require(source.count('path = "upstream/rattle"') == 1, "unexpected upstream layout")
    (module / "MODULE.bazel").write_text(source.replace(
        'path = "upstream/rattle"', 'path = "../../upstream/rattle"'))
    inputs = {k: observed(module / k) for k in ("app", "runtime")}
    require(inputs["app"] == observed(folder / "candidate/app"), "app staging drift")
    write(folder / "inputs.json", inputs)
    write(folder / "expected-tests.json", expected)
    request = folder / "request.json"
    write(request, {
        "workspace": str(module), "home": str(area / "home"), "evidence": str(folder / "link"),
        "compilerSha256": lock["compilerSha256"], "libraryLock": str(LOCK), "name": NAME,
        "cacheArchiveSha256": lock["cacheSha256"], "inputs": str(folder / "inputs.json"),
        "tests": str(folder / "expected-tests.json"), "tools": tools(work)})
    try:
        checked_test(work, folder, "engine", BUILD, {"PROVEN_ENGINE_REQUEST": str(request)}, 2400)
    finally:
        for path in (".bazelrc", "MODULE.bazel"):
            if (module / path).is_file():
                shutil.copyfile(module / path, folder / path)
    require(inputs == read(folder / "link/inputs.json")
            and all(observed(module / k) == files for k, files in inputs.items()), "build input drift")
    return module


def inspect(work, folder, variant):
    trusted = REPO / "tests/iteration-domain" / variant
    evidence = folder.parent
    lock = read(LOCK)
    reuse = provenance(lock, evidence / "upstream/spawns.json")
    require(read(evidence / "library.lock.json") == lock
            and read(evidence / "upstream/reuse.json") == reuse | {"lockSha256": sha(LOCK)},
            "unrelated upstream replay")
    before = generate(work, folder, trusted, LIMITS[variant])
    expected = read(trusted / "policy/unit.json") | read(REPO / "framework/runtime-tests.json")
    require(expected[TARGET + "_test"] == ["admission::witnesses::response"], "wrong domain suite")
    module = build(work, folder, expected, lock)
    after = audit(work, folder, trusted, module)
    link = folder / "link"
    engine = read(link / "engine.json")
    proof, tests, library = engine["program"], engine["tests"], engine["upstream"]
    require(engine["kind"] == "BUILT" and library == read(link / "upstream/receipt.json")
            and after == before | {"build": {"program": proof, "tests": tests}}, "independent replay drift")
    for receipt in (proof, tests, library):
        require(receipt["logs"] and all(sha(link / relative(p)) == h for p, h in receipt["logs"].items()),
                "changed action log")
    phases = [(a["target"], a["mnemonic"]) for a in proof["actions"]]
    require(proof["target"] == TARGET and proof["compilerSha256"] == lock["compilerSha256"]
            and phases.count((TARGET + ".tests", "RattleTheorem")) == 1
            and all(phases.count((TARGET, step)) == 1 for step in
                    ("RattleBodies", "RattleTheorem", "RattleVerdict", "RattlePublish")),
            "missing or repeated production actions")
    suites = {k: sorted(v["passed"]) for k, v in tests["suites"].items()}
    require(suites == {k: sorted(v) for k, v in expected.items()}
            and tests["programInvocation"] == proof["invocation"]["invocationId"], "native test drift")
    elf = link / "products" / NAME
    digest = proof["archivedSha256"]
    require(sha(elf) == sha(elf.with_suffix(".verdict")) == digest == tests["programElfSha256"]
            and not elf.with_suffix(".verdict.axioms").exists(), "verdict and ELF differ")
    return {"status": "OBSERVED", "releaseCredit": False, "variant": variant, "limit": LIMITS[variant],
                "runId": (evidence / "run-id").read_text().strip(),
                "revision": (evidence / "runner.txt").read_text().splitlines()[0],
                "source": sha(folder / "source.json"), "generated": sha(folder / "files.json"),
                "sha256": digest, "invocation": tests["programInvocation"], "suites": suites,
                "engine": sha(link / "engine.json"), "audit": sha(folder / "after.report.json")}


if __name__ == "__main__":
    root = Path.cwd() / "evidence/domain"
    root.mkdir()
    try:
        require(len(sys.argv) == 2 and sys.argv[1] in LIMITS, "unknown view")
        result = inspect(Path.cwd(), root, sys.argv[1])
        write(root / "summary.json", result)
        print(result, flush=True)
    except Exception:
        (root / "failure.log").write_text(traceback.format_exc())
        raise
