"""Authenticate the full decision checker and exercise its private wire interface."""

from pathlib import Path
import shutil
import sys

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.build import build, runnable
from toolchain.invoke import run, write
from toolchain.m0.experiment import module_files, success
from toolchain.m0.warm import check_inputs, read


def experiment():
    root = Path.cwd()
    module = root / "external"
    record = root / "evidence/acceptance"
    record.mkdir()
    folder = record / "checked"
    original = REPO / "acceptance"
    package = module / "acceptance"
    common = REPO / "framework/specs/Generality.antt"
    require(not any(f.is_symlink() for f in original.rglob("*")), "indirect input")
    require(not common.is_symlink(), "indirect shared logic")
    package.mkdir()
    for part in ("proofs", "src", "specs"):
        shutil.copytree(original / part, package / part)
    shutil.copyfile(original / "BUILD.bazel", package / "BUILD.bazel")
    copy = package / "specs/Generality.antt"
    require(not copy.exists(), "shadowed G7")
    shutil.copyfile(common, copy)
    require(sha(copy) == sha(common), "shared logic differs")
    inputs = module_files(package)
    write(record / "sources.json", inputs)
    shutil.copytree(package, record / "inputs")
    lock = read(REPO / "toolchain/library.lock.json")
    result = build(module, folder, "//acceptance:acceptance", lock["compilerSha256"],
                   measured_upstream=True)
    if result.code:
        print((folder / "build.log").read_text()[-5000:], flush=True)
    success(result)
    binding = check_inputs(lock, folder)
    binary = runnable(folder)
    driver = original / "tests/cases.py"
    success(run(record, record, "vectors", [
        sys.executable, "-IB", driver, "run", "--binary", binary,
        "--sha256", binding["publishedSha256"], "--out", record / "cases",
    ], seconds=300, env={}))
    require(sha(binary) == binding["verdictSha256"] == sha(folder / "program.verdict"),
            "checker changed")
    require(module_files(package) == inputs, "input changed")
    write(record / "observation.json", {
        "runId": (root / "evidence/run-id").read_text().strip(),
        "invocationId": binding["invocationId"],
        "issuedSha256": binding["publishedSha256"],
        "testedSha256": sha(binary),
        "driverSha256": sha(driver),
        "sharedSha256": sha(common),
        "tests": read(record / "cases/summary.json"),
    })


if __name__ == "__main__":
    experiment()
