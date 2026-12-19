"""M1 host experiment. The observed faulty log still requires independent attribution."""

import difflib
import json
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.build import BAZEL, LOCK, build
from toolchain.invoke import run, write
from toolchain.m0.experiment import module_files, run_binary, success
from toolchain.m0.warm import check_inputs, read

SITE = "        let left = available - quantity;"
CHANGE = "        let left = available;"
MODEL = "53f804a5b7cef7de662925e4ccb38f059db3eae141c7aabd09d1f2a2cbb0fd0e"
WITNESSES = "e781abef80c319c27b5e09a7e86b05eeff3ff3006ecf241463f0a31c57dfeff1"


def controls(module, log):
    app = HERE / "app"
    files = module_files(app)
    require(not any(f.is_symlink() for f in app.rglob("*")), "indirect input")
    for package in ("app", "faulty", "repeat"):
        copy = module / package
        shutil.copytree(app, copy)
        entry = copy / "src/main.rt"
        original = entry.read_text()
        require(original.count(SITE) == 1, "ambiguous M-EXACT")
        if package == "faulty":
            entry.write_text(original.replace(SITE, CHANGE))
        if package != "app":
            (log / (package + ".diff")).write_text(
                "".join(
                    difflib.unified_diff(
                        original.splitlines(True),
                        entry.read_text().splitlines(True),
                        "app/src/main.rt",
                        package + "/src/main.rt",
                    )
                )
            )
        observed = module_files(copy)
        require(files.keys() == observed.keys(), "file set changed")
        delta = [k for k in files if files[k] != observed[k]]
        require(delta == (["src/main.rt"] if package == "faulty" else []), "wrong edit")
        shutil.copytree(copy, log / "inputs" / package)
        write(log / (package + ".sha256.json"), observed)


def experiment():
    root = Path.cwd()
    module = root / "external"
    log = root / "evidence/m1"
    log.mkdir()
    lock = read(REPO / "toolchain/library.lock.json")
    compiler = lock["compilerSha256"]
    run_id = (root / "evidence/run-id").read_text().strip()
    model = REPO / "tests/wire/oracle.py"
    require(sha(model) == MODEL, "unapproved oracle")
    success(
        run(
            log,
            log,
            "oracle",
            [sys.executable, "-IB", model],
            stdout=log / "witnesses.json",
            seconds=10,
            env={},
        )
    )
    require(sha(log / "witnesses.json") == WITNESSES, "independent model drift")
    controls(module, log)
    records = {}
    for package in ("app", "faulty", "repeat"):
        folder = log / package
        target = f"//{package}:inventory"
        result = build(module, folder, target, compiler)
        records[package] = {
            "exit": result.code,
            "target": target,
            "log": sha(folder / "build.log"),
        }
        if package == "faulty":
            # Never execute even a verified mutant.
            continue
        if result.code:
            print((folder / "build.log").read_text()[-5000:], flush=True)
        success(result)
        binding = check_inputs(lock, folder)
        run_binary(folder)
        records[package].update(
            invocationId=binding["invocationId"], elf=binding["archivedSha256"]
        )
    require(
        records["app"]["invocationId"] != records["repeat"]["invocationId"],
        "replayed baseline",
    )
    require(records["app"]["elf"] == records["repeat"]["elf"], "control differs")
    for package in records:
        require(
            module_files(module / package) == read(log / (package + ".sha256.json")),
            "changed inputs",
        )
    write(
        log / "observations.json",
        dict(
            runId=run_id,
            compiler=compiler,
            checks=records,
            oracle=MODEL,
            witnesses=WITNESSES,
        ),
    )
    print(json.dumps(records, sort_keys=True))
    require(records["faulty"]["exit"] == 1, "no recognized failed build for M-EXACT")
    for phase in ("first", "warm"):
        success(
            run(
                module,
                log,
                phase,
                [
                    *BAZEL,
                    "run",
                    *LOCK,
                    "//app:inventory.dev",
                    "--",
                    "--only",
                    "reserve",
                ],
            )
        )


if __name__ == "__main__":
    experiment()
