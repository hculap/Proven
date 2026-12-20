"""M2 operator. Run T02, build its fresh output and try single-change controls."""

from pathlib import Path
import difflib
import shutil
import sys

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.build import build
from toolchain.invoke import run, write
from toolchain.m0.experiment import module_files, run_binary, success
from toolchain.m0.warm import check_inputs, read

SWAP = (
    "let o = get_inventory(s, id);",
    "let o = get_inventory(s, if id == 1 { 2 } else { 1 });",
)
GUARD = (
    "if body_quantity < 1 { return Checked_reserve::Bad_reserve; }",
    '// Lower bound deliberately removed by the operator.',
)


def changed(source, mutation):
    original, edited = mutation
    require(source.count(original) == 1, "mutation is not unique")
    return source.replace(original, edited)


def probe():
    root = Path.cwd()
    module = root / "external"
    record = root / "evidence/m2"
    record.mkdir()
    lock = read(REPO / "toolchain/library.lock.json")
    run_id = (root / "evidence/run-id").read_text().strip()
    app = REPO / "examples/inventory"
    inspector = root / "rust-build/debug/proven-inspect"
    success(run(root, record, "generation", [
        sys.executable, "-IB", REPO / "tests/contract/generation.py",
        "--app", app, "--profile", "base", "--logs", record / "T02",
        "--run-id", run_id, "--", inspector, app,
    ], stdout=record / "generation.json", seconds=180, env={}))
    source = record / "T02/identical/1/output"
    require(sha(source / "openapi.json") == sha(REPO / "tests/contract/reference/base.openapi.json"),
            "reference mismatch")
    results = {}
    for package, mutation in [("app", None), ("swap", SWAP), ("guard", GUARD)]:
        staged = module / package
        shutil.copytree(source / "app", staged)
        if mutation:
            entry = staged / "src/main.rt"
            before = entry.read_text()
            after = changed(before, mutation)
            entry.write_text(after)
            (record / (package + ".diff")).write_text("".join(difflib.unified_diff(
                before.splitlines(True), after.splitlines(True), "app/src/main.rt",
                package + "/src/main.rt")))
        shutil.copytree(staged, record / "inputs" / package)
        folder = record / package
        result = build(module, folder, f"//{package}:inventory",
                       lock["compilerSha256"], measured_upstream=True)
        results[package] = {"exit": result.code, "log": sha(folder / "build.log")}
        require(module_files(staged) == module_files(record / "inputs" / package),
                "input changed")
        if not mutation:
            if result.code:
                print((folder / "build.log").read_text()[-5000:], flush=True)
            success(result)
            receipt = check_inputs(lock, folder)
            run_binary(folder)
            results[package].update(invocationId=receipt["invocationId"],
                                    elf=receipt["archivedSha256"])
        else:
            require(result.code == 1, "unexpected mutant build status")
    write(record / "observation.json", {
        "runId": run_id, "checks": results, "inspector": sha(inspector),
        "compiler": lock["compilerSha256"], "generated": module_files(source),
    })


if __name__ == "__main__":
    probe()
