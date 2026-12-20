"""Replay the M2 small caller and actual full-program proof controls."""

import argparse
import difflib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain import actions
from toolchain.actions import require, sha
from toolchain.cycle.rejection import theorem_failure
from toolchain.m0 import library, warm
from toolchain.m0.classify import metrics
from toolchain.m0.experiment import module_files
from toolchain.m0.library import WORK, read


def check(review):
    identity = read(HERE / "caller2.lock.json")
    require(sha(review / "checksums.txt") == identity["checksumsSha256"], "wrong capture")
    library.checked_files(review)
    log = review / "evidence/m2"
    worker = WORK / "evidence/m2"
    m = read(log / "observation.json")
    lock = read(REPO / "toolchain/library.lock.json")
    require(m["runId"] == identity["runId"] and
            m["compiler"] == identity["compilerSha256"] == lock["compilerSha256"], "run mismatch")
    generation = read(log / "generation.json")
    require(generation["runId"] == m["runId"] and generation["status"] == "PASS"
            and not generation["failures"] and len(generation["cases"]) == 103, "T02")
    require((log.parent / "inspect.sha256").read_text().split()[0] == m["inspector"], "wrong adapter")
    first = log / "T02/identical/1/output"
    require(module_files(first) == module_files(log / "T02/identical/2/output") ==
            generation["generation"]["files"] == m["generated"], "nondeterministic")
    for name in ("ir.json", "openapi.json"):
        require(sha(first / name) == sha(log / "T02/reordered/3/output" / name), "order changed")
    require(sha(first / "openapi.json") == sha(first / "app/src/openapi.json") ==
            sha(REPO / "tests/contract/reference/base.openapi.json"), "schema mismatch")
    inputs = log / "inputs"
    require(module_files(first / "app") == module_files(inputs / "app"), "wrong generator output")
    app = log / "app"
    receipt = actions.audit(inputs, app, "//app:inventory", m["compiler"],
                            original=(WORK / "external", worker / "app"), measured_upstream=True)
    require(receipt == warm.check_inputs(lock, app), "actual verdict differs")
    executable = receipt["archivedSha256"]
    require(read(app / "execute.command.json") == dict(
        argv=[str(worker / "app/program")], cwd=str(worker / "app"),
        stdinSha256=None, timeoutSeconds=8), "another caller")
    require(metrics(app, "execute", 0)["start"] >= read(app / "build.metrics.json")["end"]
            and m["checks"]["app"]["elf"] == executable, "caller mismatch")
    require(m["checks"]["app"]["invocationId"] == receipt["invocationId"], "stale proof")
    original = (inputs / "app/src/main.rt").read_text()
    controls = {
        "guard": ("if body_quantity < 1 { return Checked_reserve::Bad_reserve; }",
                  "// Lower bound deliberately removed by the operator.", "validate_reserve",
                  "returns-clause-input, line 166 : ⟦specs.Validation_reserve c result⟧ where c = args.c, result = Checked_reserve-make-Accept_reserve { id = in-Number.field-0; quantity = in-Number-body_quantity.field-0; }"),
        "swap": ("let o = get_inventory(s, id);",
                 "let o = get_inventory(s, if id == 1 { 2 } else { 1 });", "dispatch",
                 "returns-clause-step, line 194 : ⟦specs.Step s cmd result⟧ where s = args.s, cmd = args.cmd, result = match-cmd.value"),
    }
    invocations = {"app": receipt["invocationId"]}
    for name, (site, edit, function, goal) in controls.items():
        clone = inputs / name
        before = module_files(inputs / "app")
        after = module_files(clone)
        require(before.keys() == after.keys()
                and [k for k in before if before[k] != after[k]] == ["src/main.rt"], "faulty edit")
        source = (clone / "src/main.rt").read_text()
        require(original.count(site) == 1 and source == original.replace(site, edit), "wrong edit")
        require((log / (name + ".diff")).read_text() == "".join(difflib.unified_diff(
            original.splitlines(True), source.splitlines(True), "app/src/main.rt",
            name + "/src/main.rt")), "control diff")
        folder = log / name
        invocations[name] = theorem_failure(
            inputs, folder, worker / name, f"//{name}:inventory", lock,
            measured_upstream=True, validation_rejected=True)
        raw = (folder / "build.log").read_text()
        require(m["checks"][name]["log"] == sha(folder / "build.log"), "unbound response")
        require(re.findall(r"^error: .*", raw, re.M) ==
                [f"error: `{function}` has goals that its tactic doesn't prove"] * 2, "wrong errors")
        require(re.findall(r"^ +goal (.*)$", raw, re.M) == [goal] * 2, "unrelated rejection")
        if name == "guard":
            require(raw.count("at `known.in-Number-body_quantity.field-0` = `0`") == 2, "missing zero witness")
    require(len(set(invocations.values())) == 3, "reused actions")
    return dict(runId=m["runId"], elf=executable, invocations=invocations,
                controls={k: v[2:4] for k, v in controls.items()}, generated=m["generated"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("review", type=Path)
    print(json.dumps(check(cli.parse_args().review), sort_keys=True))

