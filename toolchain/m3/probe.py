"""M3 diagnostic controller. Never expose a candidate before its linked action audit."""

from pathlib import Path
import shutil
import sys

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.build import BAZEL, LOCK, logging
from toolchain.invoke import run, write
from toolchain.m0.experiment import module_files, success
from toolchain.m0.warm import read

PRODUCTION = "//app:inventory"
TESTS = ["//runtime:runtime_test", "//app:inventory_test"]


def record_program(root, work, output, source, app):
    folder = output / "link"
    folder.mkdir()
    shutil.copytree(source / "app", root / "app")
    runtime = REPO / "runtime"
    package = root / "runtime"
    package.mkdir()
    shutil.copyfile(runtime / "BUILD.bazel", package / "BUILD.bazel")
    for name in ("src", "specs", "proofs"):
        require(not any(p.is_symlink() for p in (runtime / name).rglob("*")), "runtime link")
        shutil.copytree(runtime / name, package / name)
    required = read(app / "policy/unit.json") | read(REPO / "framework/runtime-tests.json")
    write(output / "expected-tests.json", required)
    inputs = {k: module_files(root / k) for k in ("app", "runtime")}
    require(inputs["app"] == module_files(source / "app"), "wrong app")
    write(output / "measurements.json", inputs)
    write(folder / "inputs.json", inputs)
    inspector = work / "rust-build/debug/proven-audit"

    def audit(stage):
        path = output / (stage + ".audit.json")
        success(run(work, output, stage + "-audit", [
            inspector, stage, root, folder, output / "measurements.json",
            output / "expected-tests.json", "inventory",
        ], stdout=path, seconds=100, env={}))
        return read(path)

    audit("inputs")
    flags = [*LOCK, "--disk_cache=" + str(work / "upstream-cache")]
    for phase, query in [("program", PRODUCTION), ("tests", "set(" + " ".join(TESTS) + ")")]:
        success(run(root, folder, phase + "-graph", [
            *BAZEL, "aquery", *flags, "--include_commandline", "--include_param_files",
            "--output=jsonproto", "deps(" + query + ")",
        ], stdout=folder / (phase + ".json")))
    audit("graphs")
    build = folder / "program"
    success(run(root, build, "launch", [*BAZEL, "build", *flags, *logging(build), PRODUCTION]))
    products = folder / "products"
    products.mkdir()
    for name in ("inventory", "inventory.verdict"):
        built = root / "bazel-bin/app" / name
        require(built.is_file() and not built.is_symlink(), "invalid product")
        shutil.copyfile(built, products / name)
    receipt = audit("program")
    binary = products / "inventory"
    require(sha(binary) == receipt["program"]["archivedSha256"], "audit identity")
    binary.chmod(0o500)
    tests = folder / "tests"
    status = run(root, tests, "launch", [*BAZEL, "test", *flags, *logging(tests), *TESTS])
    for key in ("runtime/runtime_test", "app/inventory_test"):
        archive = folder / "testlogs" / key
        archive.mkdir(parents=True)
        for file in ("test.log", "test.xml"):
            src = root / "bazel-testlogs" / key / file
            if src.is_file():
                shutil.copyfile(src, archive / file)
    success(status)
    full = audit("tests")
    require(full["program"] == receipt["program"], "replayed receipt changed")
    for k in inputs:
        require(inputs[k] == module_files(root / k), "changed build inputs")
    return binary, full["program"]["archivedSha256"]


def probe():
    work = Path.cwd()
    root = work / "external"
    record = work / "evidence/m3"
    record.mkdir()
    run_id = (work / "evidence/run-id").read_text().strip()
    app = REPO / "examples/inventory"
    inspector = work / "rust-build/debug/proven-inspect"
    success(run(work, record, "generation", [
        sys.executable, "-IB", REPO / "tests/contract/generation.py",
        "--app", app, "--profile", "base", "--logs", record / "T02",
        "--run-id", run_id, "--", inspector, app,
    ], stdout=record / "generation.json", seconds=180, env={}))
    source = record / "T02/identical/1/output"
    require(sha(source / "openapi.json") == sha(REPO / "tests/contract/reference/base.openapi.json"),
            "reference mismatch")
    binary, digest = record_program(root, work, record, source, app)
    success(run(work, record, "wire", [
        sys.executable, "-IB", REPO / "tests/wire/run.py",
        "--run-id", run_id, "--logs", record / "wire", "--elf", binary,
        "--sha256", digest, "--openapi", source / "openapi.json",
        "--suite", "T04", "--suite", "T05", "--suite", "T09",
    ], stdout=record / "wire.json", seconds=900, env={}))
    require(sha(binary) == digest, "changed measured executable")


if __name__ == "__main__":
    probe()
