"""Generate and independently audit additive changes, then run each checked service."""

import os
import shutil
import sys
import traceback
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require
from toolchain.history.fixtures import trusted
from toolchain.invoke import now, run, sha, write
from toolchain.m0.experiment import module_files, success
from toolchain.m0.warm import read

# Test expectations are fixed independently of emitted metadata.
EXTENSIONS = {"inventory": ["alpha"], "echo": ["alpha", "zulu"]}
AUDITOR = "generation::generality::hosted::authorized"
GENERATOR = "generation::generality::tests::export"
BUILD = "engine::tests::authorized_guest"


def checked_test(work, evidence, log, test, env, seconds=120):
    args = [work / "engine-tests", "--ignored", "--exact", test, "--nocapture"]
    write(evidence / f"{log}.environment.json", env)
    success(run(work, evidence, log, args, seconds=seconds, env=env))
    transcript = (evidence / f"{log}.log").read_text()
    require(f"test {test} ..." in transcript and
            "test result: ok. 1 passed; 0 failed; 0 ignored;" in transcript,
            f"missing actual test execution: {test}")


def observed(root):
    require(root.is_dir() and not root.is_symlink(), "invalid root")
    require(all(not e.is_symlink() and (e.is_dir() or e.is_file()) for e in root.rglob("*")),
            "unexpected file type")
    return module_files(root)


def prepare(work, folder, name):
    """Use a fresh editable view and an independent frozen source on each step."""
    stages, hashes = [], []
    for i in range(len(EXTENSIONS[name]) + 1):
        parent = folder / f"stage-{i}"
        parent.mkdir()
        approved, candidate = parent / "trusted", parent / "candidate"
        produced = parent / "generated"
        trusted(name, i, approved)
        shutil.copytree(approved, candidate)
        snapshot = observed(approved)
        require(snapshot == observed(candidate), "candidate staging")
        write(parent / "approved.json", snapshot)
        env = dict(PROVEN_G7_NATIVE="1", PROVEN_G7_PROJECT=str(candidate),
                   PROVEN_G7_POLICY=str(approved), PROVEN_G7_OUTPUT=str(produced))
        if i:
            env["PROVEN_G7_PRIOR"] = os.pathsep.join(s["trusted"] for s in stages)
        checked_test(work, parent, "generate", GENERATOR, env)
        require(snapshot == observed(approved) == observed(candidate), "input drift during generation")
        generated = observed(produced)
        require(generated["app/specs/Generality.antt"] == sha(REPO / "framework/specs/Generality.antt"),
                "unreviewed theorem module")
        write(parent / "generated.json", generated)
        instance = read(produced / "instance.json")
        required = ["U01", "U02", "U03"] + (["U04"] if i else [])
        require(instance["shared"] == required and
                [p["inserted"] for p in instance["predecessors"]] == EXTENSIONS[name][:i],
                "unexpected U04 insertion list")
        for j, earlier in enumerate(stages):
            original = Path(earlier["generated"]) / "app/specs/G7Declaration.antt"
            replay = produced / f"app/specs/G7Prior{j}Declaration.antt"
            require(original.read_bytes() == replay.read_bytes(), "different frozen declaration")
        stages.append(dict(trusted=str(approved), generated=str(produced)))
        hashes.append((snapshot, generated))
    return stages, hashes


def unchanged(stages, hashes):
    for stage, (approved, produced) in zip(stages, hashes, strict=True):
        root = Path(stage["trusted"])
        require(approved == observed(root) == observed(root.with_name("candidate")), "changed source")
        require(produced == observed(Path(stage["generated"])), "changed output")


def audit(work, folder, name, stages, module=None):
    phase = "before" if module is None else "after"
    request = folder / f"{phase}.json"
    output = folder / f"{phase}.report.json"
    job = dict(stages=stages, output=str(output))
    if module:
        job["build"] = dict(workspace=str(module), folder=str(folder))
    write(request, job)
    checked_test(work, folder, phase, AUDITOR, {"PROVEN_HISTORY_REQUEST": str(request)})
    report = read(output)
    require(report["name"] == name and len(report["receipts"]) == len(stages), "receipt set")
    require([r["stage"] for r in report["controls"]] == list(range(1, len(stages))), "missing controls")
    for row in report["controls"]:
        require(all(row[k]["kind"] == "evidence" for k in ("missing", "substituted")),
                "wrong negative classification")
    require((report["build"] is None) == (module is None), "audit phase mismatch")
    if module:
        before = read(folder / "before.report.json")
        require(before == (report | dict(build=None)), "inconsistent pre/post-build authority")
    return report


def linked(work, folder, name, generated):
    """Use the production engine and its reviewed upstream-only cache policy."""
    area = work / name
    module = area / "module"
    module.mkdir()
    shutil.copytree(generated / "app", module / "app")
    for path in ("src", "proofs", "specs"):
        shutil.copytree(REPO / "runtime" / path, module / "runtime" / path)
    shutil.copyfile(REPO / "runtime/BUILD.bazel", module / "runtime/BUILD.bazel")
    for path in (".bazelversion", "MODULE.bazel.lock"):
        shutil.copyfile(REPO / path, module / path)
    source = (REPO / "MODULE.bazel").read_text()
    require(source.count('path = "upstream/rattle"') == 1, "unexpected upstream layout")
    (module / "MODULE.bazel").write_text(source.replace(
        'path = "upstream/rattle"', 'path = "../../upstream/rattle"'))
    lock = read(REPO / "toolchain/library.lock.json")
    bazel_sha, rel = (work / "evidence/bazel.sha256").read_text().split()
    bazel = (work / rel).resolve(strict=True)
    require(bazel.is_relative_to(work / "home/.cache/bazelisk") and sha(bazel) == bazel_sha,
            "unexpected Bazel path or binary")
    caches = list((work / "home/.cache/bazel").glob("_bazel_*/cache/repos/v1"))
    require(len(caches) == 1, "ambiguous cache root")
    active = {k: observed(module / k) for k in ("app", "runtime")}
    require(active["app"] == observed(generated / "app"), "wrong source")
    write(folder / "inputs.json", active)
    write(folder / "expected-tests.json", read(REPO / "examples" / name / "policy/unit.json")
          | read(REPO / "framework/runtime-tests.json"))
    write(folder / "request.json", dict(
        workspace=str(module), home=str(area / "home"), evidence=str(folder / "link"),
        compilerSha256=lock["compilerSha256"], libraryLock=str(REPO / "toolchain/library.lock.json"),
        cacheArchiveSha256=lock["cacheSha256"], name=name, inputs=str(folder / "inputs.json"),
        tests=str(folder / "expected-tests.json"),
        tools=dict(kind="prepared", bazel=str(bazel), bazelSha256=bazel_sha,
                   upstream=str(work / "upstream/rattle"), repositoryCache=str(caches[0])),
    ))
    checked_test(work, folder, "engine", BUILD, {"PROVEN_ENGINE_REQUEST": str(folder / "request.json")}, 2400)
    for path in (".bazelrc", "MODULE.bazel"):
        shutil.copyfile(module / path, folder / path)
    for k in active:
        require(observed(module / k) == active[k], "source drift")
    return module


def inspect(work, folder, name, run_id):
    stages, hashes = prepare(work, folder, name)
    audit(work, folder, name, stages)
    unchanged(stages, hashes)
    generated = Path(stages[-1]["generated"])
    module = linked(work, folder, name, generated)
    unchanged(stages, hashes)
    report = audit(work, folder, name, stages, module)
    engine = read(folder / "link/engine.json")
    require(engine["kind"] == "BUILT" and engine["tests"] and
            all(report["build"][k] == engine[k] for k in ("program", "tests")),
            "production engine and independent capture replay differ")
    binary = folder / "link/products" / name
    verdict = binary.with_suffix(".verdict")
    checksum = engine["program"]["archivedSha256"]
    require(sha(binary) == checksum == sha(verdict), "ELF mismatch")
    binary.chmod(0o500)
    first = Path(stages[0]["generated"]) / "openapi.json"
    success(run(work, folder, "exercise", [
        "/usr/bin/python3", "-IB", REPO / "toolchain/history/exercise.py", name, run_id,
        binary, checksum, folder / "wire", first, generated / "openapi.json",
    ], stdout=folder / "wire.json", seconds=300, env={}))
    wire = read(folder / "wire.json")
    require(wire["sha256"] == checksum and wire["runId"] == run_id and
            wire["name"] == name and wire["result"] == "PASS", "wire execution")
    unchanged(stages, hashes)
    require(sha(binary) == sha(verdict) == checksum, "changed ELF")
    result = dict(name=name, runId=run_id, status="PASS", sha256=checksum,
                  commands=EXTENSIONS[name], wire=wire, audit=sha(folder / "after.report.json"),
                  engine=sha(folder / "link/engine.json"), instance=sha(generated / "instance.json"))
    write(folder / "result.json", result)
    print(name, checksum, "PASS", flush=True)


def main():
    work = Path.cwd()
    root = work / "evidence/history"
    root.mkdir()
    run_id = (work / "evidence/run-id").read_text().strip()
    started = now()
    failed = []
    for name in EXTENSIONS:
        folder = root / name
        folder.mkdir()
        try:
            inspect(work, folder, name, run_id)
        except Exception:
            failed.append(name)
            (folder / "failure.log").write_text(traceback.format_exc())
            traceback.print_exc()
    write(root / "summary.json", dict(runId=run_id, started=started, ended=now(),
          status="FAIL" if failed else "PASS", failed=failed,
          source=sha(work / "evidence/proven.sha256")))
    require(not failed, f"failed U04 checks: {failed}")


if __name__ == "__main__":
    main()
