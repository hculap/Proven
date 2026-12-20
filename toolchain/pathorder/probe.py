"""Disposable guest only. Generate twice, check both bindings, build and exercise one ELF."""

import shutil
import sys
import traceback
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "tests")]
from toolchain.actions import require, sha
from toolchain.cli.prepare import verified_cache
from toolchain.devtest.probe import tools
from toolchain.history.probe import BUILD, GENERATOR, checked_test, observed
from toolchain.invoke import run, write
from toolchain.m0.experiment import success
from toolchain.m0.warm import provenance, read
from toolchain.pathorder.checks import NAME, TRUSTED, before, program, projection, result, swap
from toolchain.sensitivity.probe import COMPARISON, LOCK


def audit(work, folder, phase, workspace=None):
    request = folder / f"{phase}.json"
    candidate = "swapped" if phase == "swapped" else "candidate"
    job = dict(trusted=str(TRUSTED), reference=str(folder / "reference"),
               candidate=str(folder / candidate), files=str(folder / "files.json"),
               output=str(folder / f"{phase}.report.json"))
    if workspace:
        job["workspace"] = str(workspace)
    write(request, job)
    checked_test(work, folder, phase, COMPARISON, {"PROVEN_COMPARISON_REQUEST": str(request)})


def prepare(work, folder):
    write(folder / "source.json", observed(TRUSTED))
    shutil.copytree(TRUSTED, folder / "source")
    for role, source in (("reference", TRUSTED), ("candidate", folder / "source")):
        checked_test(work, folder, "generate-" + role, GENERATOR, dict(
            PROVEN_G7_NATIVE="1", PROVEN_G7_PROJECT=str(source), PROVEN_G7_POLICY=str(TRUSTED),
            PROVEN_G7_OUTPUT=str(folder / role)))
    write(folder / "files.json", observed(folder / "reference"))
    write(folder / "closure.json", projection(folder / "candidate"))
    audit(work, folder, "before")
    # The altered tree is a comparison input only. Never pass it to the compiler.
    path = shutil.copytree(folder / "candidate", folder / "swapped") / "instance.json"
    path.write_bytes(swap(path.read_bytes()))
    audit(work, folder, "swapped")
    before(folder)


def build(work, folder):
    area = work / NAME
    lock = read(LOCK)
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
    write(folder / "expected-tests.json", read(TRUSTED / "policy/unit.json")
          | read(REPO / "framework/runtime-tests.json"))
    request = folder / "request.json"
    write(request, dict(
        workspace=str(module), home=str(area / "home"), evidence=str(folder / "link"),
        compilerSha256=lock["compilerSha256"], libraryLock=str(LOCK), name=NAME,
        cacheArchiveSha256=lock["cacheSha256"], inputs=str(folder / "inputs.json"),
        tests=str(folder / "expected-tests.json"), tools=tools(work)))
    try:
        checked_test(work, folder, "engine", BUILD, {"PROVEN_ENGINE_REQUEST": str(request)}, 2400)
    finally:
        for path in (".bazelrc", "MODULE.bazel"):
            if (module / path).is_file():
                shutil.copyfile(module / path, folder / path)
    require(all(observed(module / k) == files for k, files in inputs.items()), "build input drift")
    audit(work, folder, "after", module)


def inspect(work, folder):
    evidence = folder.parent
    run_id = (evidence / "run-id").read_text().strip()
    lock = read(LOCK)
    reuse = provenance(lock, evidence / "upstream/spawns.json")
    require(read(evidence / "library.lock.json") == lock
            and read(evidence / "upstream/reuse.json") == reuse | dict(lockSha256=sha(LOCK)),
            "unrelated upstream replay")
    prepare(work, folder)
    build(work, folder)
    elf, digest = program(folder)
    launch = work / NAME / "launch"
    shutil.copyfile(elf, launch)
    require(sha(launch) == digest, "ELF copy mismatch")
    launch.chmod(0o500)
    success(run(work, folder, "exercise", [
        "/usr/bin/python3", "-IBS", REPO / "tests/pathorder/observe.py", run_id,
        launch, digest, folder / "wire", folder / "candidate/openapi.json",
    ], stdout=folder / "wire.json", seconds=300, env={}))
    require(sha(launch) == digest, "launch file changed")
    summary = result(folder)
    write(folder / "summary.json", summary)
    print(summary, flush=True)


if __name__ == "__main__":
    root = Path.cwd() / "evidence" / NAME
    root.mkdir()
    try:
        inspect(Path.cwd(), root)
    except Exception:
        (root / "failure.log").write_text(traceback.format_exc())
        raise
