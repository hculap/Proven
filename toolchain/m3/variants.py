"""Instrument and recheck isolated caller variants before exercising them."""

from pathlib import Path
import difflib
import shutil
import sys

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.invoke import run, write
from toolchain.m0.experiment import module_files, success
from toolchain.m0.warm import read


def variant(work, record, app, source, kind):
    area = work / kind
    module = area / "module"
    folder = record / kind
    inputs = folder / "generated"
    inputs.mkdir(parents=True)
    module.mkdir()
    inspector = work / "rust-build/debug/proven-inspect"
    success(run(work, folder, "generate", [
        inspector, app, app, inputs, "--profile", "base", "--phase", kind,
    ], seconds=30, env={}))
    files = module_files(inputs)
    original = module_files(source)
    require(files.keys() == original.keys(), "changed file set")
    changed = {k for k in files if files[k] != original[k]}
    expected = {"app/src/main.rt"}
    if kind == "counts":
        expected |= {"app/src/witnesses.rt", "bindings.json", "sources.json", "instance.json"}
        initial, observed = (read(p / "instance.json") for p in (source, inputs))
        require(initial["trace"] is False and observed["trace"] is True
                and initial["typed"] != observed["typed"]
                and initial | {"trace": True, "typed": observed["typed"]} == observed,
                "changed proof instance outside the counted prefix")
    require(changed == expected, "unexpected edits " + repr(changed))
    delta = ""
    for path in sorted(changed):
        old = (source / path).read_text()
        new = (inputs / path).read_text()
        delta += "".join(difflib.unified_diff(
            old.splitlines(True), new.splitlines(True), "production/" + path,
            kind + "/" + path))
    (folder / "control.diff").write_text(delta)
    shutil.copytree(inputs / "app", module / "app")
    shutil.copytree(work / "external/runtime", module / "runtime")
    for path in (".bazelversion", "MODULE.bazel.lock"):
        shutil.copyfile(REPO / path, module / path)
    (module / "MODULE.bazel").write_text(
        (REPO / "MODULE.bazel").read_text().replace('path = "upstream/rattle"',
                                                  'path = "../../upstream/rattle"'))
    lock = read(REPO / "toolchain/library.lock.json")
    bazel_sha, bazel = (work / "evidence/bazel.sha256").read_text().split()
    bazel = (work / bazel).resolve(strict=True)
    require(bazel.is_relative_to(work / "home/.cache/bazelisk") and sha(bazel) == bazel_sha,
            "unexpected Bazel path or binary")
    repo_caches = list((work / "home/.cache/bazel").glob("_bazel_*/cache/repos/v1"))
    require(len(repo_caches) == 1, "ambiguous cache root")
    active = {k: module_files(module / k) for k in ("app", "runtime")}
    require(active["runtime"] == read(record / "measurements.json")["runtime"]
            and active["app"] == module_files(inputs / "app"), "variant sources")
    write(folder / "inputs.json", active)
    write(folder / "request.json", dict(
        workspace=str(module), home=str(area / "home"), evidence=str(folder / "link"),
        compilerSha256=lock["compilerSha256"], libraryLock=str(REPO / "toolchain/library.lock.json"),
        cacheArchiveSha256=lock["cacheSha256"], name="inventory", inputs=str(folder / "inputs.json"),
        tests=str(record / "expected-tests.json"),
        tools=dict(kind="prepared", bazel=str(bazel), bazelSha256=bazel_sha,
                   upstream=str(work / "upstream/rattle"), repositoryCache=str(repo_caches[0])),
    ))
    driver = work / "engine-tests"
    success(run(work, folder, "engine", [driver, "--ignored", "--exact",
        "engine::tests::authorized_guest", "--nocapture"], seconds=2100,
        env={"PROVEN_ENGINE_REQUEST": str(folder / "request.json")}))
    for path in (".bazelrc", "MODULE.bazel"):
        shutil.copyfile(module / path, folder / path)
    result = read(folder / "link/engine.json")
    require(result["kind"] == "BUILT" and result["tests"], "incomplete build")
    binary = folder / "link/products/inventory"
    digest = result["program"]["archivedSha256"]
    require(sha(binary) == digest == sha(binary.with_suffix(".verdict")), "ELF mismatch")
    binary.chmod(0o500)
    for k in active:
        require(module_files(module / k) == active[k], "variant drift")
    return binary, digest


def exercise(work, record, run_id, app, source, binary, digest):
    products = {"production": (binary, digest)}
    arguments = []
    for kind, role in (("counts", "instrumented"), ("pressure", "pressure")):
        path, checksum = products[kind] = variant(work, record, app, source, kind)
        arguments.extend([f"--{role}-elf", path, f"--{role}-sha256", checksum])
    require(len(set(d for _, d in products.values())) == 3, "different checked programs required")
    status = run(work, record, "wire", [
        sys.executable, "-IB", REPO / "tests/wire/run.py", "--run-id", run_id,
        "--logs", record / "wire", "--elf", binary, "--sha256", digest,
        "--openapi", source / "openapi.json", *arguments,
    ], stdout=record / "wire.json", seconds=1200, env={})
    summary = read(record / "wire.json")
    print(summary, flush=True)
    for path, digest in products.values():
        require(sha(path) == digest, "binary changed during exercise")
    if summary["results"]["T06"]["status"] == "PASS":
        success(run(work, record, "schema", [
            work / "validator/bin/python", "-IB", REPO / "tests/contract/openapi.py",
            "--run-id", run_id, "--profile", "base", "--document", source / "openapi.json",
            "--reference", REPO / "tests/contract/reference/base.openapi.json",
            "--embedded", work / "external/app/src/openapi.json",
            "--http-body", record / "wire/T06/openapi.http.json",
        ], stdout=record / "schema.json", seconds=80, env={}))
    success(status)
    require(summary["completeWireCoverage"], "wire coverage incomplete")

