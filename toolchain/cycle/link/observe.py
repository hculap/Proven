"""Measure the pinned cross-crate and test harness actions with real executions.

This experiment records the action grammar. No product gate uses its results
as verification of any application.
"""

from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]))
from toolchain.actions import require, sha, spawns, check_run
from toolchain.build import BAZEL, LOCK, logging
from toolchain.invoke import run, write
from toolchain.m0.experiment import success, module_files

APP = "//app:probe_app"
TESTS = ["//runtime:runtime_test", "//app:probe_app_test"]


def observe():
    work = Path.cwd()
    root = work / "external"
    out = work / "evidence/link"
    out.mkdir()
    for part in ("app", "runtime"):
        shutil.copytree(HERE / part, root / part)
    inputs = {k: module_files(root / k) for k in ("app", "runtime")}
    write(out / "inputs.json", inputs)
    cache = work / "upstream-cache"
    locked = [*LOCK, "--disk_cache=" + str(cache)]
    for name, query in [("program", APP), ("tests", "set(" + " ".join(TESTS) + ")")]:
        success(
            run(
                root,
                out,
                name + "-graph",
                [
                    *BAZEL,
                    "aquery",
                    *locked,
                    "--include_commandline",
                    "--include_param_files",
                    "--output=jsonproto",
                    "deps(" + query + ")",
                ],
                stdout=out / (name + ".json"),
            )
        )
    for name, command, targets in [
        ("program", "build", [APP]),
        ("tests", "test", TESTS),
    ]:
        logs = out / name
        status = run(
            root, logs, "launch", [*BAZEL, command, *locked, *logging(logs), *targets]
        )
        print((logs / "launch.log").read_text()[-2500:], flush=True)
        success(status)
        counts = {}
        for step in spawns(logs / "spawns.json"):
            owner = step["targetLabel"]
            counts[owner + " " + step["mnemonic"] + " " + step["runner"]] = (
                counts.get(owner + " " + step["mnemonic"] + " " + step["runner"], 0) + 1
            )
            if owner.startswith(("//app:", "//runtime:")) and step[
                "mnemonic"
            ].startswith("Rattle"):
                check_run(step)
        write(logs / "observed.json", counts)
    for part in inputs:
        require(inputs[part] == module_files(root / part), "input drift")
    for suffix in ("", ".verdict"):
        f = "probe_app" + suffix
        shutil.copyfile(root / "bazel-bin/app" / f, out / f)
    require(sha(out / "probe_app") == sha(out / "probe_app.verdict"), "output mismatch")


if __name__ == "__main__":
    observe()
